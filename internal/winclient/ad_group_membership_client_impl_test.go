// Package winclient — unit tests for ADGroupMembershipClientImpl
// (windows_ad_group_membership).
//
// Tests stub the package-level runActiveDirectoryPowerShell hook (see
// active_directory_test.go: stubADRun / adOKEnvelope / adErrEnvelope) so no
// real SSH connection is required. The queue stub records every script+stdin
// pair and replays canned envelopes in order, which is what the phased
// Create/Update flows need (preflight read, per-member resolution, batched
// add/remove, readback).
//
// Proof strategy (behavioural, not script-text only): the queue returns
// host-shaped envelope payloads (member attribute as an array, as a single
// unwrapped string, and as null — the three PS 5.1 ConvertTo-Json shapes)
// and the tests assert the resulting Go state, the classified errors
// (errors.Is against the typed sentinels), the ADR-0012 observed-state
// contract on partial failures, and the exact cmdlet call sequence.
// Script-text assertions (psQuote-only interpolation, @__AdCommon splat,
// LDAPFilter form split, never Get-ADGroupMember / never -Filter) are
// regression pins layered on top of those behavioural tests.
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

const adGroupMembershipTestGroupGUID = "b2c3d4e5-1111-2222-3333-444455556677"
const adGroupMembershipTestGroupDN = "CN=AppAdmins,OU=Groups,DC=lab,DC=priv"
const adGroupMembershipTestGroupSAM = "appadmins"
const adGroupMembershipTestGroupSID = "S-1-5-21-111-222-333-1109"

const adGroupMembershipTestAliceDN = "CN=Alice,OU=People,DC=lab,DC=priv"
const adGroupMembershipTestAliceGUID = "a1b2c3d4-4444-5555-6666-777788889999"
const adGroupMembershipTestAliceSID = "S-1-5-21-111-222-333-1105"
const adGroupMembershipTestAliceSAM = "alice"

const adGroupMembershipTestBobDN = "CN=Bob,OU=People,DC=lab,DC=priv"
const adGroupMembershipTestBobGUID = "c2d3e4f5-5555-6666-7777-888899990000"
const adGroupMembershipTestBobSID = "S-1-5-21-111-222-333-1106"
const adGroupMembershipTestBobSAM = "bob"

const adGroupMembershipTestCarolDN = "CN=Carol,OU=People,DC=lab,DC=priv"
const adGroupMembershipTestCarolGUID = "d3e4f5a6-6666-7777-8888-999900001111"

const adGroupMembershipTestForeignDN = "CN=ForeignUser,CN=ForeignSecurityPrincipals,DC=lab,DC=priv"

func newADGroupMembershipTestClient(t *testing.T, adCfg ActiveDirectoryConfig) *ADGroupMembershipClientImpl {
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
	return NewWindowsADGroupMembershipClient(c)
}

// adGroupMembershipGroupData returns the JSON shape emitted by
// Get-ADGroupMembershipData for the managed group.
func adGroupMembershipGroupData(members any) map[string]any {
	return map[string]any{
		"object_guid":        "{B2C3D4E5-1111-2222-3333-444455556677}",
		"distinguished_name": adGroupMembershipTestGroupDN,
		"members":            members,
	}
}

func adGroupMembershipResolveData(dn, guid string) map[string]any {
	return map[string]any{
		"distinguished_name": dn,
		"object_guid":        guid,
	}
}

// --- queued runner stub ----------------------------------------------------

type adGroupMembershipStubCall struct {
	script string
	stdin  string
}

type adGroupMembershipStubResponse struct {
	stdout string
	stderr string
	err    error
}

type adGroupMembershipQueueStub struct {
	calls     []adGroupMembershipStubCall
	responses []adGroupMembershipStubResponse
}

func (s *adGroupMembershipQueueStub) run(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
	idx := len(s.calls)
	s.calls = append(s.calls, adGroupMembershipStubCall{script: script, stdin: stdin})
	if idx >= len(s.responses) {
		return "", "", fmt.Errorf("ad_group_membership stub: unexpected call #%d (script prefix %.80q)", idx, script)
	}
	r := s.responses[idx]
	return r.stdout, r.stderr, r.err
}

// stubADGroupMembershipQueue installs the queue stub for the test.
func stubADGroupMembershipQueue(t *testing.T, responses ...adGroupMembershipStubResponse) *adGroupMembershipQueueStub {
	t.Helper()
	stub := &adGroupMembershipQueueStub{responses: responses}
	t.Cleanup(stubADRun(stub.run))
	return stub
}

func adGroupMembershipOKResp(t *testing.T, data any) adGroupMembershipStubResponse {
	t.Helper()
	return adGroupMembershipStubResponse{stdout: adOKEnvelope(t, data)}
}

func adGroupMembershipErrResp(t *testing.T, kind, msg string) adGroupMembershipStubResponse {
	t.Helper()
	return adGroupMembershipStubResponse{stdout: adErrEnvelope(t, kind, msg)}
}

func adGroupMembershipReadResp(t *testing.T, members any) adGroupMembershipStubResponse {
	t.Helper()
	return adGroupMembershipOKResp(t, adGroupMembershipGroupData(members))
}

func adGroupMembershipResolveResp(t *testing.T, dn, guid string) adGroupMembershipStubResponse {
	t.Helper()
	return adGroupMembershipOKResp(t, adGroupMembershipResolveData(dn, guid))
}

func adGroupMembershipAddedResp(t *testing.T) adGroupMembershipStubResponse {
	t.Helper()
	return adGroupMembershipOKResp(t, map[string]any{"added": true})
}

func adGroupMembershipRemovedResp(t *testing.T) adGroupMembershipStubResponse {
	t.Helper()
	return adGroupMembershipOKResp(t, map[string]any{"removed": true})
}

// adGroupMembershipCallKinds classifies each recorded call by the cmdlet it
// invokes, for phase-order assertions (add must precede remove in Update).
func adGroupMembershipCallKinds(stub *adGroupMembershipQueueStub) []string {
	var out []string
	for _, c := range stub.calls {
		switch {
		case strings.Contains(c.script, "Add-ADGroupMember"):
			out = append(out, "add")
		case strings.Contains(c.script, "Remove-ADGroupMember"):
			out = append(out, "remove")
		case strings.Contains(c.script, "Get-ADObject"):
			out = append(out, "resolve")
		case strings.Contains(c.script, "Get-ADGroup @__AdCommon"):
			out = append(out, "read")
		default:
			out = append(out, "?")
		}
	}
	return out
}

func adGroupMembershipAssertKinds(t *testing.T, stub *adGroupMembershipQueueStub, want ...string) {
	t.Helper()
	got := adGroupMembershipCallKinds(stub)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("call kinds = %v, want %v", got, want)
	}
}

func adGroupMembershipAssertNoExit(t *testing.T, script string) {
	t.Helper()
	if strings.Contains(script, "exit") {
		t.Error("script must never use exit (persistent-session safety / one-shot envelope)")
	}
}

func adGroupMembershipErrOf(t *testing.T, err error) *ADGroupMembershipError {
	t.Helper()
	var aerr *ADGroupMembershipError
	if !errors.As(err, &aerr) {
		t.Fatalf("err = %v (%T), want *ADGroupMembershipError", err, err)
	}
	return aerr
}

func adGroupMembershipEqualStrings(a, b []string) bool {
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

// ---------------------------------------------------------------------------
// Error type / kind mapping
// ---------------------------------------------------------------------------

func TestADGroupMembershipError_ErrorIsAndSentinels(t *testing.T) {
	cause := errors.New("transport-fail")
	e := NewADGroupMembershipError(ADGroupMembershipErrorPermission, "access denied", cause,
		map[string]string{"host": "winad01"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap() must return cause")
	}
	if !errors.Is(e, ErrADGroupMembershipPermission) {
		t.Error("errors.Is(err, ErrADGroupMembershipPermission) must match on Kind")
	}
	if errors.Is(e, ErrADGroupMembershipNotFound) {
		t.Error("permission error must not match the not_found sentinel")
	}
	if !IsADGroupMembershipError(e, ADGroupMembershipErrorPermission) {
		t.Error("IsADGroupMembershipError must report the permission kind")
	}
	if IsADGroupMembershipError(e, ADGroupMembershipErrorNotFound) {
		t.Error("IsADGroupMembershipError must not report not_found for a permission error")
	}
}

func TestADGroupMembershipErrorSentinelKinds(t *testing.T) {
	cases := []struct {
		sentinel error
		kind     string
	}{
		{ErrADGroupMembershipNotFound, "not_found"},
		{ErrADGroupMembershipGroupNotEmpty, "group_not_empty"},
		{ErrADGroupMembershipPermission, "permission_denied"},
		{ErrADGroupMembershipServerUnreachable, "server_unreachable"},
		{ErrADGroupMembershipAuthentication, "authentication_failed"},
		{ErrADGroupMembershipInvalidInput, "invalid_input"},
		{ErrADGroupMembershipModuleMissing, "module_missing"},
		{ErrADGroupMembershipUnknown, "unknown"},
	}
	for _, tc := range cases {
		var ae *ADGroupMembershipError
		if !errors.As(tc.sentinel, &ae) {
			t.Errorf("sentinel kind %q is not an *ADGroupMembershipError", tc.kind)
		}
		if ae.Kind != tc.kind {
			t.Errorf("sentinel Kind = %q, want %q", ae.Kind, tc.kind)
		}
		if ae.Resource != "windows_ad_group_membership" {
			t.Errorf("sentinel Resource = %q, want windows_ad_group_membership", ae.Resource)
		}
	}
}

func TestMapADGroupMembershipKind(t *testing.T) {
	for _, k := range []string{"not_found", "group_not_empty", "permission_denied",
		"server_unreachable", "authentication_failed", "invalid_input", "module_missing"} {
		if got := mapADGroupMembershipKind(k); string(got) != k {
			t.Errorf("mapADGroupMembershipKind(%q) = %q, want passthrough", k, got)
		}
	}
	for _, k := range []string{"already_exists", "", "garbage", "NOT_FOUND", "unknown"} {
		if got := mapADGroupMembershipKind(k); got != ADGroupMembershipErrorUnknown {
			t.Errorf("mapADGroupMembershipKind(%q) = %q, want unknown", k, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Payload parsing (host-shaped PS 5.1 output)
// ---------------------------------------------------------------------------

func TestParseADGroupMembershipMembersShapes(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{"array", `["CN=Alice,DC=lab","CN=Bob,DC=lab"]`, []string{"CN=Alice,DC=lab", "CN=Bob,DC=lab"}},
		{"single string (PS5 unwrap)", `"CN=Alice,DC=lab"`, []string{"CN=Alice,DC=lab"}},
		{"null", `null`, []string{}},
		{"missing", ``, []string{}},
		{"empty string", `""`, []string{}},
		{"empty array", `[]`, []string{}},
		{"empty entries filtered", `["CN=Alice,DC=lab",""]`, []string{"CN=Alice,DC=lab"}},
		// DNs contain commas and must never be split.
		{"dn with commas kept whole", `"CN=Alice,OU=People,DC=lab,DC=priv"`, []string{"CN=Alice,OU=People,DC=lab,DC=priv"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseADGroupMembershipMembers(json.RawMessage(tc.raw))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !adGroupMembershipEqualStrings(got, tc.want) {
				t.Errorf("members = %v, want %v", got, tc.want)
			}
		})
	}
	for _, raw := range []string{`42`, `{"x":1}`, `[1,2]`} {
		if _, err := parseADGroupMembershipMembers(json.RawMessage(raw)); err == nil {
			t.Errorf("members payload %s must error (neither array nor string)", raw)
		}
	}
}

func TestParseADGroupMembershipGroupPayload(t *testing.T) {
	st, err := parseADGroupMembershipGroupPayload("read", json.RawMessage(
		`{"object_guid":"{B2C3D4E5-1111-2222-3333-444455556677}","distinguished_name":"CN=AppAdmins,OU=Groups,DC=lab,DC=priv","members":["CN=Alice,DC=lab"]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if st.id != adGroupMembershipTestGroupGUID {
		t.Errorf("id = %q, want unbraced lowercase %q", st.id, adGroupMembershipTestGroupGUID)
	}
	if st.dn != adGroupMembershipTestGroupDN {
		t.Errorf("dn = %q", st.dn)
	}
	if !adGroupMembershipEqualStrings(st.members, []string{"CN=Alice,DC=lab"}) {
		t.Errorf("members = %v", st.members)
	}

	if _, err := parseADGroupMembershipGroupPayload("read", json.RawMessage(`not json`)); !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Errorf("bad JSON err = %v, want unknown", err)
	}
	if _, err := parseADGroupMembershipGroupPayload("read", json.RawMessage(
		`{"object_guid":"","distinguished_name":"CN=X,DC=lab","members":[]}`)); !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Errorf("empty guid err = %v, want unknown", err)
	}
	if _, err := parseADGroupMembershipGroupPayload("read", json.RawMessage(
		`{"object_guid":"b2c3d4e5-1111-2222-3333-444455556677","distinguished_name":"CN=X,DC=lab","members":42}`)); !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Errorf("bad members err = %v, want unknown", err)
	}
}

func TestParseADGroupMembershipResolvePayload(t *testing.T) {
	got, err := parseADGroupMembershipResolvePayload("resolve_identity", json.RawMessage(
		`{"distinguished_name":"CN=Alice,DC=lab","object_guid":"{A1B2C3D4-4444-5555-6666-777788889999}"}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.ObjectGUID != adGroupMembershipTestAliceGUID {
		t.Errorf("ObjectGUID = %q, want normalized %q", got.ObjectGUID, adGroupMembershipTestAliceGUID)
	}
	if _, err := parseADGroupMembershipResolvePayload("resolve_identity", json.RawMessage(
		`{"distinguished_name":"","object_guid":"x"}`)); !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Errorf("empty DN err = %v, want unknown", err)
	}
	if _, err := parseADGroupMembershipResolvePayload("resolve_identity", json.RawMessage(`{`)); !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Errorf("bad JSON err = %v, want unknown", err)
	}
}

// ---------------------------------------------------------------------------
// Pure diff / dedupe / state-building behaviour
// ---------------------------------------------------------------------------

func TestADGroupMembershipDiffDedupeBuildState(t *testing.T) {
	aliceByDN := adGroupMembershipResolvedMember{configured: adGroupMembershipTestAliceDN, dn: adGroupMembershipTestAliceDN, guid: adGroupMembershipTestAliceGUID}
	aliceByGUID := adGroupMembershipResolvedMember{configured: "{" + strings.ToUpper(adGroupMembershipTestAliceGUID) + "}", dn: adGroupMembershipTestAliceDN, guid: adGroupMembershipTestAliceGUID}
	bobBySAM := adGroupMembershipResolvedMember{configured: adGroupMembershipTestBobSAM, dn: adGroupMembershipTestBobDN, guid: adGroupMembershipTestBobGUID}
	foreignSpaced := adGroupMembershipResolvedMember{configured: "cn=foreignuser, cn=foreignsecurityprincipals, dc=lab, dc=priv", dn: "cn=foreignuser, cn=foreignsecurityprincipals, dc=lab, dc=priv"}
	foreignExact := adGroupMembershipResolvedMember{configured: adGroupMembershipTestForeignDN, dn: adGroupMembershipTestForeignDN}

	// Dedupe: same GUID in two forms collapses to the first; foreign DN
	// spellings denoting one DN collapse canonically; distinct objects keep order.
	deduped := adGroupMembershipDedupeResolved([]adGroupMembershipResolvedMember{aliceByDN, aliceByGUID, bobBySAM, foreignSpaced, foreignExact})
	if len(deduped) != 3 || deduped[0].configured != adGroupMembershipTestAliceDN ||
		deduped[1].configured != adGroupMembershipTestBobSAM || deduped[2].configured != foreignSpaced.configured {
		t.Fatalf("deduped = %+v, want [aliceDN bobSAM foreignSpaced]", deduped)
	}

	observed := &adGroupMembershipObservedGroup{
		id:      adGroupMembershipTestGroupGUID,
		dn:      adGroupMembershipTestGroupDN,
		members: []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN, adGroupMembershipTestForeignDN},
	}
	// Alice configured by SAM denotes observed Alice DN; Carol is missing;
	// Bob + foreign observed are extras (verbatim).
	carol := adGroupMembershipResolvedMember{configured: adGroupMembershipTestCarolGUID, dn: adGroupMembershipTestCarolDN, guid: adGroupMembershipTestCarolGUID}
	aliceBySAM := adGroupMembershipResolvedMember{configured: adGroupMembershipTestAliceSAM, dn: adGroupMembershipTestAliceDN, guid: adGroupMembershipTestAliceGUID}
	missing, extras := adGroupMembershipDiff(observed.members, []adGroupMembershipResolvedMember{aliceBySAM, carol})
	if len(missing) != 1 || missing[0].configured != adGroupMembershipTestCarolGUID {
		t.Errorf("missing = %+v, want [carol]", missing)
	}
	if !adGroupMembershipEqualStrings(extras, []string{adGroupMembershipTestBobDN, adGroupMembershipTestForeignDN}) {
		t.Errorf("extras = %v, want verbatim [bobDN foreignDN]", extras)
	}

	// BuildState: configured forms preserved (incl. duplicate forms of one
	// object), unmatched observed kept verbatim, empty groupForm falls back
	// to the observed GUID.
	st := adGroupMembershipBuildState(observed, []adGroupMembershipResolvedMember{aliceBySAM, aliceByDN}, "")
	if st.ID != adGroupMembershipTestGroupGUID || st.Group != adGroupMembershipTestGroupGUID {
		t.Errorf("state identity = %q/%q, want GUID/GUID fallback", st.ID, st.Group)
	}
	wantMembers := []string{adGroupMembershipTestAliceSAM, adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN, adGroupMembershipTestForeignDN}
	if !adGroupMembershipEqualStrings(st.Members, wantMembers) {
		t.Errorf("state members = %v, want %v", st.Members, wantMembers)
	}

	// Bare read (desired nil): every observed DN verbatim, groupForm used.
	st2 := adGroupMembershipBuildState(observed, nil, " "+adGroupMembershipTestGroupSAM+" ")
	if st2.Group != adGroupMembershipTestGroupSAM {
		t.Errorf("bare state group = %q, want trimmed configured form", st2.Group)
	}
	if !adGroupMembershipEqualStrings(st2.Members, observed.members) {
		t.Errorf("bare state members = %v, want observed verbatim", st2.Members)
	}
}

// ---------------------------------------------------------------------------
// Stdin composition + script builders (regression pins; behaviour above)
// ---------------------------------------------------------------------------

func TestADGroupMembershipStdinAndPasswordNeverInScript(t *testing.T) {
	noCred := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	if got := noCred.adGroupMembershipStdin(); got != "" {
		t.Errorf("no credential: stdin = %q, want empty", got)
	}
	withCred := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{
		Server: "dc01.lab.priv", Username: "LAB\\svc-terraform", Password: "SvcSecret!sentinel-9xQ",
	})
	if got := withCred.adGroupMembershipStdin(); got != "SvcSecret!sentinel-9xQ\n" {
		t.Errorf("with credential: stdin = %q, want exactly the service password line", got)
	}
	for name, body := range map[string]string{
		"read":    buildADGroupMembershipReadBody(adGroupMembershipTestGroupDN),
		"resolve": buildADGroupMembershipResolveBody(adGroupMembershipTestAliceSID),
		"add":     buildADGroupMembershipAddBody(adGroupMembershipTestGroupGUID, []string{adGroupMembershipTestAliceDN}),
		"remove":  buildADGroupMembershipRemoveBody(adGroupMembershipTestGroupGUID, []string{adGroupMembershipTestAliceDN}),
	} {
		script := buildActiveDirectoryScript(withCred.cfg, body)
		if strings.Contains(script, "SvcSecret!sentinel-9xQ") {
			t.Errorf("%s script leaks the service password", name)
		}
		adGroupMembershipAssertNoExit(t, script)
		if !strings.Contains(script, "@__AdCommon") {
			t.Errorf("%s full script must carry the @__AdCommon splat", name)
		}
	}
}

func TestBuildADGroupMembershipBodies(t *testing.T) {
	read := buildADGroupMembershipReadBody(adGroupMembershipTestGroupSAM)
	for _, want := range []string{
		"Get-ADGroup @__AdCommon -Identity 'appadmins'",
		"-Properties @('ObjectGUID','DistinguishedName','member')",
		"Get-ADGroupMembershipData",
		"object_guid",
		"distinguished_name",
		"members",
	} {
		if !strings.Contains(read, want) {
			t.Errorf("read body missing %q\n---\n%s", want, read)
		}
	}
	// Correctness core: reads use the member ATTRIBUTE, never
	// Get-ADGroupMember (ADWS 5000-entry limit / foreign-forest errors).
	// The helper is named Get-ADGroupMembershipData, so the pin targets
	// the cmdlet invocation forms (followed by splat/parameter), not the
	// bare prefix the helper name shares.
	if strings.Contains(read, "Get-ADGroupMember @") || strings.Contains(read, "Get-ADGroupMember -") {
		t.Errorf("read body must never call Get-ADGroupMember:\n%s", read)
	}

	add := buildADGroupMembershipAddBody(adGroupMembershipTestGroupGUID, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN})
	for _, want := range []string{
		"Add-ADGroupMember @__AdCommon -Identity '" + adGroupMembershipTestGroupGUID + "'",
		"-Members @('CN=Alice,OU=People,DC=lab,DC=priv','CN=Bob,OU=People,DC=lab,DC=priv')",
		"-Confirm:$false",
	} {
		if !strings.Contains(add, want) {
			t.Errorf("add body missing %q\n---\n%s", want, add)
		}
	}
	remove := buildADGroupMembershipRemoveBody(adGroupMembershipTestGroupGUID, []string{adGroupMembershipTestAliceDN})
	for _, want := range []string{
		"Remove-ADGroupMember @__AdCommon -Identity '" + adGroupMembershipTestGroupGUID + "'",
		"-Members @('CN=Alice,OU=People,DC=lab,DC=priv')",
		"-Confirm:$false",
	} {
		if !strings.Contains(remove, want) {
			t.Errorf("remove body missing %q\n---\n%s", want, remove)
		}
	}
	if strings.Contains(remove, "Remove-ADGroup @") || strings.Contains(add, "Remove-ADGroup") {
		t.Errorf("membership scripts must never touch the group object (Remove-ADGroup):\nadd=%s\nremove=%s", add, remove)
	}
	for name, body := range map[string]string{"read": read, "add": add, "remove": remove} {
		adGroupMembershipAssertNoExit(t, body)
		if !strings.Contains(body, "@__AdCommon") {
			t.Errorf("%s body must splat @__AdCommon", name)
		}
		if strings.Contains(body, "Get-ADGroupMember @") || strings.Contains(body, "Get-ADGroupMember -") {
			t.Errorf("%s body must never call Get-ADGroupMember", name)
		}
	}
}

// TestBuildADGroupMembershipResolveBody_FormSplit pins the resolution split
// by form: DN and objectGUID (braced or bare) via Get-ADObject -Identity;
// SID and sAMAccountName via an escaped -LDAPFilter with the not_found
// null guard (Get-ADObject -Identity rejects SID/sAM strings on RSAT).
func TestBuildADGroupMembershipResolveBody_FormSplit(t *testing.T) {
	const nullGuard = "if ($null -eq $__o) { throw ('Cannot find an object with identity: ' + $__id) }"
	bracedGUID := "{" + strings.ToUpper(adGroupMembershipTestAliceGUID) + "}"
	specialSAM := "bo*ss(x)"
	specialFilter := "(sAMAccountName=" + escapeLDAPFilterValue(specialSAM) + ")"

	cases := []struct {
		name          string
		identity      string
		wantContains  []string
		wantNotIn     []string
		wantNullGuard bool
	}{
		{
			name:     "DN",
			identity: adGroupMembershipTestAliceDN,
			wantContains: []string{
				"Get-ADObject @__AdCommon -Identity " + psQuote(adGroupMembershipTestAliceDN),
			},
			wantNotIn:     []string{"-LDAPFilter", "Cannot find an object with identity"},
			wantNullGuard: false,
		},
		{
			name:     "bare GUID",
			identity: adGroupMembershipTestAliceGUID,
			wantContains: []string{
				"Get-ADObject @__AdCommon -Identity " + psQuote(adGroupMembershipTestAliceGUID),
			},
			wantNotIn:     []string{"-LDAPFilter", "Cannot find an object with identity"},
			wantNullGuard: false,
		},
		{
			name:     "braced GUID",
			identity: bracedGUID,
			wantContains: []string{
				"Get-ADObject @__AdCommon -Identity " + psQuote(bracedGUID),
			},
			wantNotIn:     []string{"-LDAPFilter", "Cannot find an object with identity"},
			wantNullGuard: false,
		},
		{
			name:     "SID",
			identity: adGroupMembershipTestAliceSID,
			wantContains: []string{
				"Get-ADObject @__AdCommon -LDAPFilter '(objectSid=" + adGroupMembershipTestAliceSID + ")'",
				"$__id = " + psQuote(adGroupMembershipTestAliceSID),
				nullGuard,
			},
			wantNotIn:     []string{"-Identity"},
			wantNullGuard: true,
		},
		{
			name:     "sAMAccountName",
			identity: adGroupMembershipTestAliceSAM,
			wantContains: []string{
				"Get-ADObject @__AdCommon -LDAPFilter '(sAMAccountName=alice)'",
				"$__id = " + psQuote(adGroupMembershipTestAliceSAM),
				nullGuard,
			},
			wantNotIn:     []string{"-Identity"},
			wantNullGuard: true,
		},
		{
			name:     "sAMAccountName with LDAP specials",
			identity: specialSAM,
			wantContains: []string{
				"Get-ADObject @__AdCommon -LDAPFilter " + psQuote(specialFilter),
				`\2a`, `\28`, `\29`,
				"$__id = " + psQuote(specialSAM),
				nullGuard,
			},
			wantNotIn:     []string{"-Identity", "(sAMAccountName=" + specialSAM + ")"},
			wantNullGuard: true,
		},
		{
			name:     "padded SID",
			identity: " " + adGroupMembershipTestAliceSID + " ",
			wantContains: []string{
				"Get-ADObject @__AdCommon -LDAPFilter '(objectSid=" + adGroupMembershipTestAliceSID + ")'",
			},
			wantNotIn:     []string{"-Identity", "(objectSid= " + adGroupMembershipTestAliceSID + " )"},
			wantNullGuard: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := buildADGroupMembershipResolveBody(tc.identity)
			for _, want := range tc.wantContains {
				if !strings.Contains(body, want) {
					t.Errorf("body missing %q\n%s", want, body)
				}
			}
			for _, unwanted := range tc.wantNotIn {
				if strings.Contains(body, unwanted) {
					t.Errorf("body must not contain %q\n%s", unwanted, body)
				}
			}
			if strings.Contains(body, "-Filter {") {
				t.Errorf("body must never use -Filter interpolation (ADR-0015)\n%s", body)
			}
			if got := strings.Contains(body, nullGuard); got != tc.wantNullGuard {
				t.Errorf("null guard present = %v, want %v (only LDAPFilter branches)\n%s", got, tc.wantNullGuard, body)
			}
			if !strings.Contains(body, "Emit-OK @{ distinguished_name = [string]$__o.DistinguishedName; object_guid = $__guid }") {
				t.Errorf("body must emit DN + GUID\n%s", body)
			}
			adGroupMembershipAssertNoExit(t, body)
		})
	}
}

func TestADGroupMembershipBuilders_InjectionIsQuoted(t *testing.T) {
	evil := "x'; $(calc) `whoami` 'y"
	add := buildADGroupMembershipAddBody(adGroupMembershipTestGroupGUID, []string{evil})
	if strings.Contains(add, "'x';") {
		t.Errorf("injection payload leaked unescaped into add script\n%s", add)
	}
	if !strings.Contains(add, psQuote(evil)) {
		t.Errorf("member must reach the script only via psQuote\n%s", add)
	}
	resolve := buildADGroupMembershipResolveBody(evil)
	if !strings.Contains(resolve, psQuote(evil)) && !strings.Contains(resolve, psQuote("(sAMAccountName="+escapeLDAPFilterValue(evil)+")")) {
		t.Errorf("identity must reach the script only via psQuote / escaped filter\n%s", resolve)
	}
	read := buildADGroupMembershipReadBody(evil)
	if !strings.Contains(read, psQuote(evil)) {
		t.Errorf("group identity must reach the script only via psQuote\n%s", read)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestADGroupMembershipRead_Behaviour(t *testing.T) {
	t.Run("array members, group is observed GUID", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t,
			adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN}))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		st, err := client.Read(context.Background(), adGroupMembershipTestGroupGUID)
		if err != nil || st == nil {
			t.Fatalf("Read: st=%v err=%v", st, err)
		}
		if st.ID != adGroupMembershipTestGroupGUID || st.Group != adGroupMembershipTestGroupGUID {
			t.Errorf("identity = %q/%q, want GUID/GUID (bare read carries observed GUID)", st.ID, st.Group)
		}
		if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN}) {
			t.Errorf("Members = %v", st.Members)
		}
		adGroupMembershipAssertKinds(t, stub, "read")
	})

	t.Run("single unwrapped member string (PS5 shape)", func(t *testing.T) {
		stubADGroupMembershipQueue(t,
			adGroupMembershipReadResp(t, adGroupMembershipTestAliceDN))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		st, err := client.Read(context.Background(), adGroupMembershipTestGroupGUID)
		if err != nil || st == nil {
			t.Fatalf("Read: st=%v err=%v", st, err)
		}
		if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceDN}) {
			t.Errorf("Members = %v, want the single DN unwrapped from a bare string", st.Members)
		}
	})

	t.Run("null members is empty group", func(t *testing.T) {
		stubADGroupMembershipQueue(t, adGroupMembershipReadResp(t, nil))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		st, err := client.Read(context.Background(), adGroupMembershipTestGroupGUID)
		if err != nil || st == nil || len(st.Members) != 0 {
			t.Fatalf("Read empty: st=%+v err=%v", st, err)
		}
	})

	t.Run("not_found is (nil, nil)", func(t *testing.T) {
		stubADGroupMembershipQueue(t,
			adGroupMembershipErrResp(t, "not_found", "Cannot find an object with identity: 'x'"))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		st, err := client.Read(context.Background(), adGroupMembershipTestGroupGUID)
		if st != nil || err != nil {
			t.Errorf("not_found Read must be (nil, nil) so the resource leaves state, got st=%v err=%v", st, err)
		}
	})

	t.Run("braced GUID id is normalised in the read identity", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t, adGroupMembershipReadResp(t, []string{}))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if _, err := client.Read(context.Background(), "{"+strings.ToUpper(adGroupMembershipTestGroupGUID)+"}"); err != nil {
			t.Fatalf("Read: %v", err)
		}
		if len(stub.calls) != 1 || !strings.Contains(stub.calls[0].script, psQuote(adGroupMembershipTestGroupGUID)) {
			t.Errorf("read script must address the group by the unbraced lowercase GUID:\n%s", stub.calls[0].script)
		}
	})

	for _, tc := range []struct {
		name     string
		resp     adGroupMembershipStubResponse
		sentinel error
	}{
		{"permission_denied", adGroupMembershipErrResp(t, "permission_denied", "access is denied"), ErrADGroupMembershipPermission},
		{"module_missing", adGroupMembershipErrResp(t, "module_missing", "__AD_MODULE_MISSING__: not installed"), ErrADGroupMembershipModuleMissing},
		{"server_unreachable", adGroupMembershipErrResp(t, "server_unreachable", "unable to contact the server"), ErrADGroupMembershipServerUnreachable},
		{"authentication_failed", adGroupMembershipErrResp(t, "authentication_failed", "logon failure"), ErrADGroupMembershipAuthentication},
		{"transport error", adGroupMembershipStubResponse{err: fmt.Errorf("dial tcp: connection refused")}, ErrADGroupMembershipUnknown},
		{"timeout", adGroupMembershipStubResponse{err: context.DeadlineExceeded}, ErrADGroupMembershipUnknown},
		{"no envelope", adGroupMembershipStubResponse{stdout: "just some warning text\n"}, ErrADGroupMembershipUnknown},
		{"malformed payload", adGroupMembershipOKResp(t, map[string]any{"object_guid": "", "distinguished_name": "CN=X,DC=lab", "members": []string{}}), ErrADGroupMembershipUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubADGroupMembershipQueue(t, tc.resp)
			client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
			st, err := client.Read(context.Background(), adGroupMembershipTestGroupGUID)
			if st != nil {
				t.Errorf("failed Read must return nil state, got %+v", st)
			}
			if !errors.Is(err, tc.sentinel) {
				t.Errorf("err = %v, want %v", err, tc.sentinel)
			}
		})
	}

	t.Run("empty id is invalid_input with no remote call", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t)
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if _, err := client.Read(context.Background(), "  "); !errors.Is(err, ErrADGroupMembershipInvalidInput) {
			t.Errorf("err = %v, want invalid_input", err)
		}
		if len(stub.calls) != 0 {
			t.Errorf("empty id must not call remotely, got %d calls", len(stub.calls))
		}
	})
}

// ---------------------------------------------------------------------------
// ResolveIdentity
// ---------------------------------------------------------------------------

func TestADGroupMembershipResolveIdentity_Behaviour(t *testing.T) {
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, "{A1B2C3D4-4444-5555-6666-777788889999}"))
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	got, err := client.ResolveIdentity(context.Background(), adGroupMembershipTestAliceSID)
	if err != nil {
		t.Fatalf("ResolveIdentity: %v", err)
	}
	if got.DistinguishedName != adGroupMembershipTestAliceDN || got.ObjectGUID != adGroupMembershipTestAliceGUID {
		t.Errorf("resolved = %+v, want alice DN + normalised GUID", got)
	}
	adGroupMembershipAssertKinds(t, stub, "resolve")
	if !strings.Contains(stub.calls[0].script, "-LDAPFilter '(objectSid="+adGroupMembershipTestAliceSID+")'") {
		t.Errorf("SID resolution must use the objectSid LDAPFilter:\n%s", stub.calls[0].script)
	}

	stubADGroupMembershipQueue(t,
		adGroupMembershipErrResp(t, "not_found", "Cannot find an object with identity: nosuch"))
	client2 := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	if _, err := client2.ResolveIdentity(context.Background(), "nosuch"); !errors.Is(err, ErrADGroupMembershipNotFound) {
		t.Errorf("unresolvable err = %v, want not_found", err)
	}

	stub3 := stubADGroupMembershipQueue(t)
	client3 := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	if _, err := client3.ResolveIdentity(context.Background(), "  "); !errors.Is(err, ErrADGroupMembershipInvalidInput) {
		t.Errorf("empty identity err = %v, want invalid_input", err)
	}
	if len(stub3.calls) != 0 {
		t.Errorf("empty identity must not call remotely, got %d calls", len(stub3.calls))
	}
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

func TestADGroupMembershipImport_FormsAndErrors(t *testing.T) {
	cases := []struct {
		identity  string
		wantGroup string
	}{
		{adGroupMembershipTestGroupGUID, adGroupMembershipTestGroupGUID},
		{"{" + strings.ToUpper(adGroupMembershipTestGroupGUID) + "}", adGroupMembershipTestGroupGUID},
		{adGroupMembershipTestGroupDN, adGroupMembershipTestGroupDN},
		{adGroupMembershipTestGroupSAM, adGroupMembershipTestGroupSAM},
		{adGroupMembershipTestGroupSID, adGroupMembershipTestGroupSID},
	}
	for _, tc := range cases {
		stub := stubADGroupMembershipQueue(t,
			adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		st, err := client.Import(context.Background(), tc.identity)
		if err != nil || st == nil {
			t.Fatalf("Import %q: st=%v err=%v", tc.identity, st, err)
		}
		if st.ID != adGroupMembershipTestGroupGUID {
			t.Errorf("Import %q: ID = %q, want observed GUID", tc.identity, st.ID)
		}
		if st.Group != tc.wantGroup {
			t.Errorf("Import %q: Group = %q, want supplied form %q (GUIDs normalised)", tc.identity, st.Group, tc.wantGroup)
		}
		if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceDN}) {
			t.Errorf("Import %q: Members = %v, want observed DNs", tc.identity, st.Members)
		}
		adGroupMembershipAssertKinds(t, stub, "read")
	}

	// Missing group is typed not_found on Import (unlike Read's nil,nil).
	stubADGroupMembershipQueue(t,
		adGroupMembershipErrResp(t, "not_found", "Cannot find an object"))
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Import(context.Background(), "nosuchgroup")
	if st != nil || !errors.Is(err, ErrADGroupMembershipNotFound) {
		t.Errorf("missing Import must be typed not_found: st=%v err=%v", st, err)
	}

	stub2 := stubADGroupMembershipQueue(t)
	client2 := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	if _, err := client2.Import(context.Background(), "  "); !errors.Is(err, ErrADGroupMembershipInvalidInput) {
		t.Errorf("empty Import err = %v, want invalid_input", err)
	}
	if len(stub2.calls) != 0 {
		t.Errorf("empty Import must not call remotely, got %d calls", len(stub2.calls))
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestADGroupMembershipCreate_HappyPath(t *testing.T) {
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil), // preflight: empty group
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipResolveResp(t, adGroupMembershipTestBobDN, adGroupMembershipTestBobGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN},
	})
	if err != nil || st == nil {
		t.Fatalf("Create: st=%v err=%v", st, err)
	}
	if st.ID != adGroupMembershipTestGroupGUID {
		t.Errorf("ID = %q, want group objectGUID", st.ID)
	}
	if st.Group != adGroupMembershipTestGroupSAM {
		t.Errorf("Group = %q, want configured sAM form preserved", st.Group)
	}
	// Configured forms preserved in state (alice by SAM, bob by DN), so a
	// second plan is empty for every identity form.
	if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN}) {
		t.Errorf("Members = %v, want configured forms [alice bobDN]", st.Members)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "resolve", "add", "read")
	addScript := stub.calls[3].script
	for _, want := range []string{
		"Add-ADGroupMember @__AdCommon -Identity " + psQuote(adGroupMembershipTestGroupGUID),
		psQuote(adGroupMembershipTestAliceDN),
		psQuote(adGroupMembershipTestBobDN),
		"-Confirm:$false",
	} {
		if !strings.Contains(addScript, want) {
			t.Errorf("add script missing %q:\n%s", want, addScript)
		}
	}
	// The raw configured sAM form must never reach Add-ADGroupMember; only
	// its resolved DN does.
	if strings.Contains(addScript, psQuote(adGroupMembershipTestAliceSAM)) {
		t.Errorf("add script must carry resolved DNs, not the configured sAM form:\n%s", addScript)
	}
	adGroupMembershipAssertNoExit(t, addScript)
}

func TestADGroupMembershipCreate_EmptySetOnEmptyGroupNoAdd(t *testing.T) {
	stub := stubADGroupMembershipQueue(t, adGroupMembershipReadResp(t, []string{}))
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupDN,
		Members: []string{},
	})
	if err != nil || st == nil {
		t.Fatalf("Create empty: st=%v err=%v", st, err)
	}
	if st.Group != adGroupMembershipTestGroupDN || len(st.Members) != 0 {
		t.Errorf("state = %+v, want configured DN group and no members", st)
	}
	adGroupMembershipAssertKinds(t, stub, "read")
}

func TestADGroupMembershipCreate_NonEmptyGroupRefused(t *testing.T) {
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}))
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestBobSAM},
	})
	if st != nil {
		t.Errorf("non-empty group Create must persist no state, got %+v", st)
	}
	if !errors.Is(err, ErrADGroupMembershipGroupNotEmpty) {
		t.Fatalf("err = %v, want group_not_empty", err)
	}
	aerr := adGroupMembershipErrOf(t, err)
	if aerr.Context["phase"] != "preflight" || aerr.Context["existing_member_count"] != "1" ||
		aerr.Context["object_guid"] != adGroupMembershipTestGroupGUID {
		t.Errorf("preflight context = %v, want phase/group/count/guid", aerr.Context)
	}
	if !strings.Contains(aerr.Message, "terraform import") {
		t.Errorf("message must carry the import hint: %q", aerr.Message)
	}
	// Nothing resolved, added or removed.
	adGroupMembershipAssertKinds(t, stub, "read")
}

func TestADGroupMembershipCreate_PreflightFailuresNoMutation(t *testing.T) {
	// Group not found at preflight.
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipErrResp(t, "not_found", "Cannot find an object"))
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group: "nosuchgroup", Members: []string{adGroupMembershipTestAliceSAM},
	})
	if st != nil || !errors.Is(err, ErrADGroupMembershipNotFound) {
		t.Errorf("missing group: st=%v err=%v, want typed not_found, no state", st, err)
	}
	adGroupMembershipAssertKinds(t, stub, "read")

	// Unresolvable member fails typed before any Add (no partial batch).
	stub2 := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipErrResp(t, "not_found", "Cannot find an object with identity: nosuchuser"))
	client2 := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st2, err2 := client2.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM, "nosuchuser"},
	})
	if st2 != nil {
		t.Errorf("unresolvable member must return nil state (nothing added), got %+v", st2)
	}
	if !errors.Is(err2, ErrADGroupMembershipNotFound) {
		t.Fatalf("err = %v, want not_found", err2)
	}
	if aerr := adGroupMembershipErrOf(t, err2); aerr.Context["member"] != "nosuchuser" {
		t.Errorf("member context = %v, want the failing configured member", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub2, "read", "resolve", "resolve")
}

func TestADGroupMembershipCreate_ForeignDNMemberPassThrough(t *testing.T) {
	// A DN-form member that does not resolve on the pinned DC (foreign
	// security principal) passes through by DN instead of failing.
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipErrResp(t, "not_found", "Cannot find an object with identity"),
		adGroupMembershipAddedResp(t),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestForeignDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestForeignDN},
	})
	if err != nil || st == nil {
		t.Fatalf("Create foreign DN: st=%v err=%v", st, err)
	}
	if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestForeignDN}) {
		t.Errorf("Members = %v, want the foreign DN verbatim", st.Members)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read")
	if !strings.Contains(stub.calls[2].script, psQuote(adGroupMembershipTestForeignDN)) {
		t.Errorf("add script must carry the foreign DN verbatim:\n%s", stub.calls[2].script)
	}
}

func TestADGroupMembershipCreate_DuplicateFormsAddedOnce(t *testing.T) {
	bracedGUID := "{" + strings.ToUpper(adGroupMembershipTestAliceGUID) + "}"
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN, bracedGUID},
	})
	if err != nil || st == nil {
		t.Fatalf("Create duplicate forms: st=%v err=%v", st, err)
	}
	// Both configured spellings preserved in state...
	if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceDN, bracedGUID}) {
		t.Errorf("Members = %v, want both configured forms preserved", st.Members)
	}
	// ...but the membership is added exactly once.
	addScript := stub.calls[3].script
	if n := strings.Count(addScript, psQuote(adGroupMembershipTestAliceDN)); n != 1 {
		t.Errorf("add script carries Alice DN %d times, want exactly 1 (deduped):\n%s", n, addScript)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "resolve", "add", "read")
}

func TestADGroupMembershipCreate_AddFailureReturnsObservedADR0012(t *testing.T) {
	// The Add envelope fails (permission) yet the re-read shows Alice was
	// in fact added: the observed state rides along with the typed error.
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipErrResp(t, "permission_denied", "access is denied"),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM},
	})
	if !errors.Is(err, ErrADGroupMembershipPermission) {
		t.Fatalf("err = %v, want permission_denied", err)
	}
	if st == nil {
		t.Fatal("partial Create must return the observed state (ADR-0012)")
	}
	if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceSAM}) {
		t.Errorf("observed Members = %v, want configured form of the actually-present member", st.Members)
	}
	if aerr := adGroupMembershipErrOf(t, err); aerr.Context["phase"] != "add" {
		t.Errorf("phase context = %v, want add", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read")

	// When the ADR-0012 re-read itself fails, no state is returned and the
	// original classified error wins.
	stub2 := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipErrResp(t, "permission_denied", "access is denied"),
		adGroupMembershipErrResp(t, "server_unreachable", "unable to contact the server"),
	)
	client2 := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st2, err2 := client2.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM},
	})
	if st2 != nil || !errors.Is(err2, ErrADGroupMembershipPermission) {
		t.Errorf("failed re-read: st=%v err=%v, want nil state + original permission error", st2, err2)
	}
	adGroupMembershipAssertKinds(t, stub2, "read", "resolve", "add", "read")
}

func TestADGroupMembershipCreate_TransportFailureOnAddReturnsObserved(t *testing.T) {
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipStubResponse{err: fmt.Errorf("dial tcp: connection refused")},
		adGroupMembershipReadResp(t, []string{}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM},
	})
	if !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Fatalf("err = %v, want unknown (transport maps to unknown)", err)
	}
	if st == nil || len(st.Members) != 0 {
		t.Fatalf("observed state = %+v, want the re-read empty group with the error", st)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read")
}

func TestADGroupMembershipCreate_ReadbackMismatch(t *testing.T) {
	// Add reports OK but the readback still lacks the member: observed
	// state + readback error (ADR-0012), never silent success.
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipReadResp(t, []string{}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM},
	})
	if err == nil || st == nil {
		t.Fatalf("st=%v err=%v, want observed state + readback error", st, err)
	}
	if !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Errorf("err = %v, want unknown readback mismatch", err)
	}
	aerr := adGroupMembershipErrOf(t, err)
	if aerr.Context["phase"] != "readback" || !strings.Contains(aerr.Context["missing_members"], adGroupMembershipTestAliceDN) {
		t.Errorf("readback context = %v, want phase=readback + missing alice DN", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read")
}

func TestADGroupMembershipCreate_InvalidInputNoRemoteCall(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input ADGroupMembershipInput
	}{
		{"empty group", ADGroupMembershipInput{Group: "  ", Members: []string{adGroupMembershipTestAliceSAM}}},
		{"blank member element", ADGroupMembershipInput{Group: adGroupMembershipTestGroupSAM, Members: []string{adGroupMembershipTestAliceSAM, " "}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := stubADGroupMembershipQueue(t)
			client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
			st, err := client.Create(context.Background(), tc.input)
			if st != nil || !errors.Is(err, ErrADGroupMembershipInvalidInput) {
				t.Errorf("st=%v err=%v, want nil + invalid_input", st, err)
			}
			if len(stub.calls) != 0 {
				t.Errorf("invalid input must not call remotely, got %d calls", len(stub.calls))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestADGroupMembershipUpdate_AddBeforeRemoveHappyPath(t *testing.T) {
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN},
	}
	stub := stubADGroupMembershipQueue(t,
		// Fresh read: alice present, carol present out-of-band (extra).
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestCarolDN}),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipResolveResp(t, adGroupMembershipTestBobDN, adGroupMembershipTestBobGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipRemovedResp(t),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN},
	})
	if err != nil || st == nil {
		t.Fatalf("Update: st=%v err=%v", st, err)
	}
	if st.ID != adGroupMembershipTestGroupGUID || st.Group != adGroupMembershipTestGroupSAM {
		t.Errorf("identity = %q/%q", st.ID, st.Group)
	}
	if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN}) {
		t.Errorf("Members = %v, want configured forms preserved after reconcile", st.Members)
	}
	// Adds run strictly before removes (never momentarily empty a group).
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "resolve", "add", "remove", "read")
	if !strings.Contains(stub.calls[3].script, psQuote(adGroupMembershipTestBobDN)) {
		t.Errorf("add script must carry only the missing member (bob):\n%s", stub.calls[3].script)
	}
	if !strings.Contains(stub.calls[4].script, psQuote(adGroupMembershipTestCarolDN)) {
		t.Errorf("remove script must carry the extra observed DN (carol):\n%s", stub.calls[4].script)
	}
}

func TestADGroupMembershipUpdate_NoChangeNoMutation(t *testing.T) {
	// Empty id parameter falls back to prior.ID; alice configured by SAM
	// already denotes the observed member, so nothing mutates and the
	// configured form is preserved without a readback round-trip.
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupDN,
		Members: []string{adGroupMembershipTestAliceSAM},
	}
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), "", prior, ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupDN,
		Members: []string{adGroupMembershipTestAliceSAM},
	})
	if err != nil || st == nil {
		t.Fatalf("Update no-change: st=%v err=%v", st, err)
	}
	if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceSAM}) {
		t.Errorf("Members = %v, want configured SAM form preserved", st.Members)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve")
	if len(stub.calls) > 0 && !strings.Contains(stub.calls[0].script, psQuote(adGroupMembershipTestGroupGUID)) {
		t.Errorf("fresh read must address the group by prior GUID id:\n%s", stub.calls[0].script)
	}
}

func TestADGroupMembershipUpdate_EmptyDesiredRemovesAllNoAdd(t *testing.T) {
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN},
	}
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN}),
		adGroupMembershipRemovedResp(t),
		adGroupMembershipReadResp(t, []string{}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{},
	})
	if err != nil || st == nil || len(st.Members) != 0 {
		t.Fatalf("Update empty: st=%+v err=%v", st, err)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "remove", "read")
	removeScript := stub.calls[1].script
	for _, dn := range []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN} {
		if !strings.Contains(removeScript, psQuote(dn)) {
			t.Errorf("remove script missing %q:\n%s", dn, removeScript)
		}
	}
}

func TestADGroupMembershipUpdate_PreMutationFailuresAreErrorOnly(t *testing.T) {
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN},
	}

	// Fresh-read failure: error-only (provider keeps prior state).
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipErrResp(t, "permission_denied", "access is denied"))
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group: adGroupMembershipTestGroupSAM, Members: []string{adGroupMembershipTestBobSAM},
	})
	if st != nil || !errors.Is(err, ErrADGroupMembershipPermission) {
		t.Errorf("fresh-read failure: st=%v err=%v, want nil + permission (error-only)", st, err)
	}
	adGroupMembershipAssertKinds(t, stub, "read")

	// Member-resolution failure after the fresh read: still pre-mutation,
	// error-only, no add/remove issued.
	stub2 := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
		adGroupMembershipErrResp(t, "not_found", "Cannot find an object with identity: nosuchuser"))
	client2 := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st2, err2 := client2.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group: adGroupMembershipTestGroupSAM, Members: []string{"nosuchuser"},
	})
	if st2 != nil || !errors.Is(err2, ErrADGroupMembershipNotFound) {
		t.Errorf("resolution failure: st=%v err=%v, want nil + not_found (error-only)", st2, err2)
	}
	adGroupMembershipAssertKinds(t, stub2, "read", "resolve")
}

func TestADGroupMembershipUpdate_AddFailureReturnsObserved(t *testing.T) {
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN},
	}
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
		adGroupMembershipResolveResp(t, adGroupMembershipTestBobDN, adGroupMembershipTestBobGUID),
		adGroupMembershipErrResp(t, "permission_denied", "access is denied"),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestBobDN},
	})
	if !errors.Is(err, ErrADGroupMembershipPermission) {
		t.Fatalf("err = %v, want permission_denied", err)
	}
	if st == nil {
		t.Fatal("post-mutation failure must return observed state (ADR-0012)")
	}
	// Observed state: alice (still there, unconfigured) verbatim; bob was
	// never added so the SAM/DN configured form must not appear.
	if !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceDN}) {
		t.Errorf("observed Members = %v, want [aliceDN]", st.Members)
	}
	if aerr := adGroupMembershipErrOf(t, err); aerr.Context["phase"] != "add" {
		t.Errorf("phase = %v, want add", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read")
}

func TestADGroupMembershipUpdate_RemoveFailureReturnsObserved(t *testing.T) {
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN, adGroupMembershipTestCarolDN},
	}
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestCarolDN}),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipErrResp(t, "permission_denied", "access is denied"),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestCarolDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceDN},
	})
	if !errors.Is(err, ErrADGroupMembershipPermission) {
		t.Fatalf("err = %v, want permission_denied", err)
	}
	if st == nil || len(st.Members) != 2 {
		t.Fatalf("observed state = %+v, want both members still present", st)
	}
	if aerr := adGroupMembershipErrOf(t, err); aerr.Context["phase"] != "remove" {
		t.Errorf("phase = %v, want remove", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "remove", "read")
}

func TestADGroupMembershipUpdate_ReadbackMismatch(t *testing.T) {
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{},
	}
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{}),
		adGroupMembershipResolveResp(t, adGroupMembershipTestBobDN, adGroupMembershipTestBobGUID),
		adGroupMembershipAddedResp(t),
		// Readback still empty: bob did not stick.
		adGroupMembershipReadResp(t, []string{}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestBobDN},
	})
	if err == nil || st == nil {
		t.Fatalf("st=%v err=%v, want observed state + readback error", st, err)
	}
	if aerr := adGroupMembershipErrOf(t, err); aerr.Context["phase"] != "readback" {
		t.Errorf("phase = %v, want readback", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read")
}

func TestADGroupMembershipUpdate_InvalidPreconditionsNoRemoteCall(t *testing.T) {
	stub := stubADGroupMembershipQueue(t)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	if _, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, nil, ADGroupMembershipInput{
		Group: adGroupMembershipTestGroupSAM, Members: []string{adGroupMembershipTestAliceSAM},
	}); !errors.Is(err, ErrADGroupMembershipInvalidInput) {
		t.Errorf("nil prior err = %v, want invalid_input", err)
	}
	if _, err := client.Update(context.Background(), "", &ADGroupMembershipState{}, ADGroupMembershipInput{
		Group: adGroupMembershipTestGroupSAM, Members: []string{adGroupMembershipTestAliceSAM},
	}); !errors.Is(err, ErrADGroupMembershipInvalidInput) {
		t.Errorf("no GUID err = %v, want invalid_input", err)
	}
	if _, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID,
		&ADGroupMembershipState{ID: adGroupMembershipTestGroupGUID},
		ADGroupMembershipInput{Group: adGroupMembershipTestGroupSAM, Members: []string{""}},
	); !errors.Is(err, ErrADGroupMembershipInvalidInput) {
		t.Errorf("blank member err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("invalid preconditions must not call remotely, got %d calls", len(stub.calls))
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestADGroupMembershipDelete_Behaviour(t *testing.T) {
	t.Run("removes all currently observed members, group object untouched", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t,
			adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN}),
			adGroupMembershipRemovedResp(t),
		)
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if err := client.Delete(context.Background(), adGroupMembershipTestGroupGUID); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		adGroupMembershipAssertKinds(t, stub, "read", "remove")
		script := stub.calls[1].script
		for _, want := range []string{
			"Remove-ADGroupMember @__AdCommon -Identity " + psQuote(adGroupMembershipTestGroupGUID),
			psQuote(adGroupMembershipTestAliceDN),
			psQuote(adGroupMembershipTestBobDN),
			"-Confirm:$false",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("remove script missing %q:\n%s", want, script)
			}
		}
		// The group object itself is never deleted.
		if strings.Contains(script, "Remove-ADGroup @") {
			t.Errorf("Delete must empty the group, never Remove-ADGroup the object:\n%s", script)
		}
	})

	t.Run("already-gone group is success", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t,
			adGroupMembershipErrResp(t, "not_found", "Cannot find an object"))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if err := client.Delete(context.Background(), adGroupMembershipTestGroupGUID); err != nil {
			t.Errorf("Delete not_found = %v, want nil (already gone)", err)
		}
		adGroupMembershipAssertKinds(t, stub, "read")
	})

	t.Run("already-empty group is success with no remove call", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t, adGroupMembershipReadResp(t, nil))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if err := client.Delete(context.Background(), adGroupMembershipTestGroupGUID); err != nil {
			t.Fatalf("Delete empty: %v", err)
		}
		adGroupMembershipAssertKinds(t, stub, "read")
	})

	t.Run("remove-phase not_found is success (group vanished mid-delete)", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t,
			adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
			adGroupMembershipErrResp(t, "not_found", "Cannot find an object"),
		)
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if err := client.Delete(context.Background(), adGroupMembershipTestGroupGUID); err != nil {
			t.Errorf("Delete remove not_found = %v, want nil", err)
		}
		adGroupMembershipAssertKinds(t, stub, "read", "remove")
	})

	t.Run("remove permission error is typed with phase context", func(t *testing.T) {
		stubADGroupMembershipQueue(t,
			adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
			adGroupMembershipErrResp(t, "permission_denied", "access is denied"),
		)
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		err := client.Delete(context.Background(), adGroupMembershipTestGroupGUID)
		if !errors.Is(err, ErrADGroupMembershipPermission) {
			t.Fatalf("err = %v, want permission_denied", err)
		}
		aerr := adGroupMembershipErrOf(t, err)
		if aerr.Context["phase"] != "remove" || !strings.Contains(aerr.Context["members"], adGroupMembershipTestAliceDN) {
			t.Errorf("context = %v, want phase=remove + attempted members", aerr.Context)
		}
	})

	t.Run("read permission error surfaces typed", func(t *testing.T) {
		stubADGroupMembershipQueue(t,
			adGroupMembershipErrResp(t, "permission_denied", "access is denied"))
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if err := client.Delete(context.Background(), adGroupMembershipTestGroupGUID); !errors.Is(err, ErrADGroupMembershipPermission) {
			t.Errorf("err = %v, want permission_denied", err)
		}
	})

	t.Run("empty id is invalid_input with no remote call", func(t *testing.T) {
		stub := stubADGroupMembershipQueue(t)
		client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
		if err := client.Delete(context.Background(), " "); !errors.Is(err, ErrADGroupMembershipInvalidInput) {
			t.Errorf("err = %v, want invalid_input", err)
		}
		if len(stub.calls) != 0 {
			t.Errorf("empty id must not call remotely, got %d calls", len(stub.calls))
		}
	})
}

func TestADGroupMembershipCreate_ReadbackFailureReturnsObserved(t *testing.T) {
	// Add succeeds, the first readback read fails (server_unreachable),
	// the ADR-0012 fetch re-reads successfully: observed state + the
	// readback cause, phase=readback.
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipErrResp(t, "server_unreachable", "unable to contact the server"),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM},
	})
	if !errors.Is(err, ErrADGroupMembershipServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable from the failed readback", err)
	}
	if st == nil || !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestAliceSAM}) {
		t.Fatalf("observed state = %+v, want alice present via the ADR-0012 fetch", st)
	}
	if aerr := adGroupMembershipErrOf(t, err); aerr.Context["phase"] != "readback" {
		t.Errorf("phase = %v, want readback", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read", "read")

	// Both readback attempts fail: nil state, original readback error.
	stub2 := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipErrResp(t, "server_unreachable", "unable to contact the server"),
		adGroupMembershipErrResp(t, "server_unreachable", "unable to contact the server"),
	)
	client2 := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st2, err2 := client2.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM},
	})
	if st2 != nil || !errors.Is(err2, ErrADGroupMembershipServerUnreachable) {
		t.Errorf("double readback failure: st=%v err=%v, want nil + readback error", st2, err2)
	}
	adGroupMembershipAssertKinds(t, stub2, "read", "resolve", "add", "read", "read")
}

func TestADGroupMembershipUpdate_ReadbackFailureReturnsObserved(t *testing.T) {
	prior := &ADGroupMembershipState{
		ID:      adGroupMembershipTestGroupGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{},
	}
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, []string{}),
		adGroupMembershipResolveResp(t, adGroupMembershipTestBobDN, adGroupMembershipTestBobGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipErrResp(t, "server_unreachable", "unable to contact the server"),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestBobDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupMembershipTestGroupGUID, prior, ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestBobDN},
	})
	if !errors.Is(err, ErrADGroupMembershipServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable from the failed readback", err)
	}
	if st == nil || !adGroupMembershipEqualStrings(st.Members, []string{adGroupMembershipTestBobDN}) {
		t.Fatalf("observed state = %+v, want bob present via the ADR-0012 fetch", st)
	}
	if aerr := adGroupMembershipErrOf(t, err); aerr.Context["phase"] != "readback" {
		t.Errorf("phase = %v, want readback", aerr.Context)
	}
	adGroupMembershipAssertKinds(t, stub, "read", "resolve", "add", "read", "read")
}

func TestADGroupMembershipResolveIdentity_MalformedPayloadViaEnvelope(t *testing.T) {
	// A resolution envelope whose DN is empty surfaces as typed unknown
	// through ResolveIdentity (not just the pure parser).
	stubADGroupMembershipQueue(t,
		adGroupMembershipOKResp(t, map[string]any{"distinguished_name": "", "object_guid": adGroupMembershipTestAliceGUID}))
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{})
	if _, err := client.ResolveIdentity(context.Background(), adGroupMembershipTestAliceSAM); !errors.Is(err, ErrADGroupMembershipUnknown) {
		t.Errorf("err = %v, want unknown for empty-DN resolution payload", err)
	}
}

// ---------------------------------------------------------------------------
// Script hygiene across a full CRUD flow (recorded calls)
// ---------------------------------------------------------------------------

func TestADGroupMembershipScripts_HygieneAcrossCreateFlow(t *testing.T) {
	stub := stubADGroupMembershipQueue(t,
		adGroupMembershipReadResp(t, nil),
		adGroupMembershipResolveResp(t, adGroupMembershipTestAliceDN, adGroupMembershipTestAliceGUID),
		adGroupMembershipAddedResp(t),
		adGroupMembershipReadResp(t, []string{adGroupMembershipTestAliceDN}),
	)
	client := newADGroupMembershipTestClient(t, ActiveDirectoryConfig{
		Server: "dc01.lab.priv", Username: "LAB\\svc-terraform", Password: "SvcSecret!sentinel-9xQ",
	})
	if _, err := client.Create(context.Background(), ADGroupMembershipInput{
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM},
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	for i, c := range stub.calls {
		adGroupMembershipAssertNoExit(t, c.script)
		if strings.Contains(c.script, "SvcSecret!sentinel-9xQ") {
			t.Errorf("call %d script leaks the service password", i)
		}
		if strings.Contains(c.script, "Get-ADGroupMember @") || strings.Contains(c.script, "Get-ADGroupMember -") {
			t.Errorf("call %d must never use Get-ADGroupMember (member attribute only)", i)
		}
		if strings.Contains(c.script, "-Filter {") {
			t.Errorf("call %d must never use -Filter interpolation", i)
		}
		if c.stdin != "SvcSecret!sentinel-9xQ\n" {
			t.Errorf("call %d stdin = %q, want exactly the service password line (password on stdin only)", i, c.stdin)
		}
	}
}
