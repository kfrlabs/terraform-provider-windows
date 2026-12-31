// Package winclient — unit tests for ADGroupClientImpl (windows_ad_group).
//
// Tests stub the package-level runActiveDirectoryPowerShell hook (see
// active_directory_test.go: stubADRun / adOKEnvelope / adErrEnvelope) so no
// real SSH connection is required. The queue stub records every script+stdin
// pair and replays canned envelopes in order, which is what the phased
// Update flow needs (move, rename, resolve managed_by, set, clear, read).
//
// Coverage focus: payload parsing (GUID normalisation, parent-DN derivation,
// scope/category projection), script builders (@__AdCommon splat on every
// cmdlet, psQuote-only interpolation incl. an injection probe), the update
// diff (set vs -Clear, managed_by resolution deferral), managed_by multi-form
// resolution (same object -> no Set + configured form echoed; different
// object -> Set with the resolved DN), and the ADR-0012 partial-failure
// contract (non-nil observed state + classified error, phase order stops).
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

const adGroupTestGUID = "b2c3d4e5-1111-2222-3333-444455556677"
const adGroupTestManagerDN = "CN=Boss,OU=People,DC=lab,DC=priv"
const adGroupTestManagerSID = "S-1-5-21-111-222-333-1105"

func adGroupStrPtr(s string) *string { return &s }

func newADGroupTestClient(t *testing.T, adCfg ActiveDirectoryConfig) *ADGroupClientImpl {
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
	return NewWindowsADGroupClient(c)
}

// adGroupPayloadData returns the JSON shape emitted by Get-ADGroupData.
func adGroupPayloadData() map[string]any {
	return map[string]any{
		"object_guid":        "{B2C3D4E5-1111-2222-3333-444455556677}",
		"distinguished_name": "CN=Developers,OU=Groups,DC=lab,DC=priv",
		"sid":                "S-1-5-21-111-222-333-1109",
		"name":               "Developers",
		"sam_account_name":   "developers",
		"group_scope":        "Global",
		"group_category":     "Security",
		"description":        "old desc",
		"display_name":       "Developers",
		"home_page":          "https://example.test/devs",
		"managed_by":         adGroupTestManagerDN,
	}
}

func adGroupPayloadWith(overrides map[string]any) map[string]any {
	m := adGroupPayloadData()
	for k, v := range overrides {
		m[k] = v
	}
	return m
}

func adGroupSampleInput() ADGroupInput {
	return ADGroupInput{
		Name:           "Developers",
		Scope:          "Global",
		Category:       adGroupStrPtr("Security"),
		SamAccountName: adGroupStrPtr("developers"),
		Path:           adGroupStrPtr("OU=Groups,DC=lab,DC=priv"),
		Description:    "old desc",
		DisplayName:    adGroupStrPtr("Developers"),
		HomePage:       "https://example.test/devs",
		ManagedBy:      adGroupTestManagerDN,
	}
}

func adGroupSampleState() *ADGroupState {
	raw, _ := json.Marshal(adGroupPayloadData())
	st, err := parseADGroupPayload("test", json.RawMessage(raw))
	if err != nil {
		panic(err)
	}
	return st
}

// adGroupInputFromState builds a desired input identical to st (no diff).
// Tests then mutate it.
func adGroupInputFromState(st *ADGroupState) ADGroupInput {
	in := ADGroupInput{
		Name:        st.Name,
		Scope:       st.Scope,
		Description: st.Description,
		HomePage:    st.HomePage,
		ManagedBy:   st.ManagedBy,
	}
	if st.Category != "" {
		in.Category = adGroupStrPtr(st.Category)
	}
	if st.SamAccountName != "" {
		in.SamAccountName = adGroupStrPtr(st.SamAccountName)
	}
	if st.Path != "" {
		in.Path = adGroupStrPtr(st.Path)
	}
	if st.DisplayName != "" {
		in.DisplayName = adGroupStrPtr(st.DisplayName)
	}
	return in
}

// --- queued runner stub ----------------------------------------------------

type adGroupStubCall struct {
	script string
	stdin  string
}

type adGroupStubResponse struct {
	stdout string
	stderr string
	err    error
}

type adGroupQueueStub struct {
	calls     []adGroupStubCall
	responses []adGroupStubResponse
}

func (s *adGroupQueueStub) run(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
	idx := len(s.calls)
	s.calls = append(s.calls, adGroupStubCall{script: script, stdin: stdin})
	if idx >= len(s.responses) {
		return "", "", fmt.Errorf("ad_group stub: unexpected call #%d (script prefix %.80q)", idx, script)
	}
	r := s.responses[idx]
	return r.stdout, r.stderr, r.err
}

// stubADGroupQueue installs the queue stub for the duration of the test.
func stubADGroupQueue(t *testing.T, responses ...adGroupStubResponse) *adGroupQueueStub {
	t.Helper()
	stub := &adGroupQueueStub{responses: responses}
	t.Cleanup(stubADRun(stub.run))
	return stub
}

func adGroupOKResp(t *testing.T, data any) adGroupStubResponse {
	t.Helper()
	return adGroupStubResponse{stdout: adOKEnvelope(t, data)}
}

func adGroupErrResp(t *testing.T, kind, msg string) adGroupStubResponse {
	t.Helper()
	return adGroupStubResponse{stdout: adErrEnvelope(t, kind, msg)}
}

// adGroupFinalResp returns the standard observed payload as a read response.
func adGroupFinalResp(t *testing.T) adGroupStubResponse {
	t.Helper()
	return adGroupOKResp(t, adGroupPayloadData())
}

func adGroupAssertSplat(t *testing.T, script string) {
	t.Helper()
	if strings.Contains(script, "exit") {
		t.Error("script must never use exit (persistent-session safety / one-shot envelope)")
	}
}

// ---------------------------------------------------------------------------
// Error type / kind mapping
// ---------------------------------------------------------------------------

func TestADGroupError_ErrorIsAndSentinels(t *testing.T) {
	cause := errors.New("transport-fail")
	e := NewADGroupError(ADGroupErrorPermission, "access denied", cause,
		map[string]string{"host": "winad01"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap() must return cause")
	}
	if !errors.Is(e, ErrADGroupPermission) {
		t.Error("errors.Is(err, ErrADGroupPermission) must match on Kind")
	}
	if errors.Is(e, ErrADGroupNotFound) {
		t.Error("permission error must not match the not_found sentinel")
	}
	if !IsADGroupError(e, ADGroupErrorPermission) {
		t.Error("IsADGroupError must report the permission kind")
	}
	if IsADGroupError(e, ADGroupErrorNotFound) {
		t.Error("IsADGroupError must not report not_found for a permission error")
	}
}

func TestADGroupErrorSentinelKinds(t *testing.T) {
	cases := []struct {
		sentinel error
		kind     string
	}{
		{ErrADGroupNotFound, "not_found"},
		{ErrADGroupAlreadyExists, "already_exists"},
		{ErrADGroupPermission, "permission_denied"},
		{ErrADGroupServerUnreachable, "server_unreachable"},
		{ErrADGroupAuthentication, "authentication_failed"},
		{ErrADGroupInvalidInput, "invalid_input"},
		{ErrADGroupModuleMissing, "module_missing"},
		{ErrADGroupUnknown, "unknown"},
	}
	for _, tc := range cases {
		var ae *ADGroupError
		if !errors.As(tc.sentinel, &ae) {
			t.Errorf("sentinel kind %q is not an *ADGroupError", tc.kind)
		}
		if ae.Kind != tc.kind {
			t.Errorf("sentinel Kind = %q, want %q", ae.Kind, tc.kind)
		}
		if ae.Resource != "windows_ad_group" {
			t.Errorf("sentinel Resource = %q, want windows_ad_group", ae.Resource)
		}
	}
}

func TestMapADGroupKind(t *testing.T) {
	for _, k := range []string{"not_found", "already_exists", "permission_denied",
		"server_unreachable", "authentication_failed", "invalid_input", "module_missing"} {
		if got := mapADGroupKind(k); string(got) != k {
			t.Errorf("mapADGroupKind(%q) = %q, want passthrough", k, got)
		}
	}
	for _, k := range []string{"password_policy", "", "garbage", "NOT_FOUND"} {
		if got := mapADGroupKind(k); got != ADGroupErrorUnknown {
			t.Errorf("mapADGroupKind(%q) = %q, want unknown", k, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Payload parsing
// ---------------------------------------------------------------------------

func TestParseADGroupPayload_HappyPath(t *testing.T) {
	st := adGroupSampleState()
	if st.ID != adGroupTestGUID {
		t.Errorf("ID = %q, want unbraced lowercase GUID %q", st.ID, adGroupTestGUID)
	}
	if st.DistinguishedName != "CN=Developers,OU=Groups,DC=lab,DC=priv" {
		t.Errorf("DistinguishedName = %q", st.DistinguishedName)
	}
	if st.Path != "OU=Groups,DC=lab,DC=priv" {
		t.Errorf("Path = %q, want parent DN", st.Path)
	}
	if st.SID != "S-1-5-21-111-222-333-1109" {
		t.Errorf("SID = %q", st.SID)
	}
	if st.Name != "Developers" || st.SamAccountName != "developers" {
		t.Errorf("Name/SamAccountName = %q/%q", st.Name, st.SamAccountName)
	}
	if st.Scope != "Global" {
		t.Errorf("Scope = %q, want Global (group_scope projection)", st.Scope)
	}
	if st.Category != "Security" {
		t.Errorf("Category = %q, want Security (group_category projection)", st.Category)
	}
	if st.Description != "old desc" || st.DisplayName != "Developers" ||
		st.HomePage != "https://example.test/devs" || st.ManagedBy != adGroupTestManagerDN {
		t.Errorf("scalar fields mismatch: %+v", st)
	}
}

func TestParseADGroupPayload_ParentDNWithEscapedComma(t *testing.T) {
	raw, _ := json.Marshal(adGroupPayloadWith(map[string]any{
		"distinguished_name": `CN=Team\, One,OU=Groups,DC=lab,DC=priv`,
	}))
	st, err := parseADGroupPayload("test", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if st.Path != "OU=Groups,DC=lab,DC=priv" {
		t.Errorf("Path = %q, want parent after escaped comma RDN", st.Path)
	}
}

func TestParseADGroupPayload_Errors(t *testing.T) {
	if _, err := parseADGroupPayload("test", json.RawMessage(`not json`)); err == nil {
		t.Error("bad JSON must error")
	} else if !errors.Is(err, ErrADGroupUnknown) {
		t.Errorf("bad JSON error kind = %v, want unknown", err)
	}
	raw, _ := json.Marshal(adGroupPayloadWith(map[string]any{"object_guid": ""}))
	if _, err := parseADGroupPayload("test", json.RawMessage(raw)); err == nil {
		t.Error("empty object_guid must error")
	} else if !errors.Is(err, ErrADGroupUnknown) {
		t.Errorf("empty guid error kind = %v, want unknown", err)
	}
}

func TestNormalizeADGroupIdentity(t *testing.T) {
	if got := normalizeADGroupIdentity("{B2C3D4E5-1111-2222-3333-444455556677}"); got != adGroupTestGUID {
		t.Errorf("braced GUID = %q, want %q", got, adGroupTestGUID)
	}
	if got := normalizeADGroupIdentity("CN=Developers,OU=Groups,DC=lab,DC=priv"); got != "CN=Developers,OU=Groups,DC=lab,DC=priv" {
		t.Errorf("DN identity mangled: %q", got)
	}
	if got := normalizeADGroupIdentity("developers"); got != "developers" {
		t.Errorf("sAM identity mangled: %q", got)
	}
	if got := normalizeADGroupIdentity("S-1-5-21-111-222-333-1109"); got != "S-1-5-21-111-222-333-1109" {
		t.Errorf("SID identity mangled: %q", got)
	}
}

// ---------------------------------------------------------------------------
// Stdin composition
// ---------------------------------------------------------------------------

func TestADGroupStdinComposition(t *testing.T) {
	noCred := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if got := noCred.adGroupStdin(); got != "" {
		t.Errorf("no credential: stdin = %q, want empty", got)
	}
	withCred := newADGroupTestClient(t, ActiveDirectoryConfig{
		Server: "dc01.lab.priv", Username: "LAB\\svc-terraform", Password: "SvcSecret!sentinel-9xQ",
	})
	got := withCred.adGroupStdin()
	if got != "SvcSecret!sentinel-9xQ\n" {
		t.Errorf("with credential: stdin = %q, want exactly the service password line", got)
	}
	// The service password must never appear in any generated script.
	for name, body := range map[string]string{
		"create":  buildADGroupCreateBody(adGroupSampleInput()),
		"read":    buildADGroupReadBody("developers"),
		"move":    buildADGroupMoveBody(adGroupTestGUID, "OU=Other,DC=lab,DC=priv"),
		"rename":  buildADGroupRenameBody(adGroupTestGUID, "Devs2"),
		"set":     buildADGroupSetBody(adGroupTestGUID, []string{"$__params['Scope'] = 'Global'"}),
		"clear":   buildADGroupClearBody(adGroupTestGUID, []string{"description"}),
		"resolve": buildADGroupResolveManagedByBody(adGroupTestManagerSID),
		"delete":  buildADGroupDeleteBody(adGroupTestGUID),
	} {
		script := buildActiveDirectoryScript(withCred.cfg, body)
		if strings.Contains(script, "SvcSecret!sentinel-9xQ") {
			t.Errorf("%s script leaks the service password", name)
		}
		adGroupAssertSplat(t, script)
	}
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

func TestBuildADGroupCreateBody(t *testing.T) {
	body := buildADGroupCreateBody(adGroupSampleInput())
	for _, want := range []string{
		"Get-ADGroup @__AdCommon -Identity 'developers'",
		"already_exists",
		"terraform import",
		"New-ADGroup @__AdCommon @__params",
		"Name = 'Developers'",
		"GroupScope = 'Global'",
		"SamAccountName",
		"GroupCategory",
		"DisplayName",
		"ManagedBy",
		"-Properties " + adGroupPropertiesPS,
		"Get-ADGroupData",
		"group_scope",
		"group_category",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("create body missing %q\n---\n%s", want, body)
		}
	}
	adGroupAssertSplat(t, body)
}

func TestBuildADGroupCreateBody_NoSamOmitsPreflight(t *testing.T) {
	in := adGroupSampleInput()
	in.SamAccountName = nil
	body := buildADGroupCreateBody(in)
	if strings.Contains(body, "preflight_sam") {
		t.Errorf("no configured sAMAccountName: preflight must be omitted\n%s", body)
	}
	if !strings.Contains(body, "New-ADGroup @__AdCommon @__params") {
		t.Errorf("create must still call New-ADGroup\n%s", body)
	}
	adGroupAssertSplat(t, body)
}

func TestBuildADGroupCreateBody_InjectionIsQuoted(t *testing.T) {
	in := adGroupSampleInput()
	in.Name = "x'; $(calc) `whoami` 'y"
	in.Description = "a'b $(evil) `tick`"
	body := buildADGroupCreateBody(in)
	// psQuote doubles single quotes: the raw payload must never appear
	// as a bare literal terminator.
	if strings.Contains(body, "'x';") {
		t.Errorf("injection payload leaked unescaped into script\n%s", body)
	}
	if !strings.Contains(body, "x''; $(calc) `whoami` ''y") {
		t.Errorf("expected psQuote-doubled payload in script\n%s", body)
	}
	if !strings.Contains(body, psQuote(in.Description)) {
		t.Errorf("description must reach the script only via psQuote\n%s", body)
	}
	adGroupAssertSplat(t, body)
}

func TestBuildADGroupPhaseBodies(t *testing.T) {
	read := buildADGroupReadBody("developers")
	if !strings.Contains(read, "Get-ADGroup @__AdCommon -Identity 'developers'") ||
		!strings.Contains(read, "-Properties "+adGroupPropertiesPS) {
		t.Errorf("read body wrong:\n%s", read)
	}

	move := buildADGroupMoveBody(adGroupTestGUID, "OU=Other,DC=lab,DC=priv")
	for _, want := range []string{
		"Get-ADGroup @__AdCommon -Identity '" + adGroupTestGUID + "'",
		"Move-ADObject @__AdCommon -Identity $__g.DistinguishedName -TargetPath 'OU=Other,DC=lab,DC=priv'",
	} {
		if !strings.Contains(move, want) {
			t.Errorf("move body missing %q\n%s", want, move)
		}
	}

	rename := buildADGroupRenameBody(adGroupTestGUID, "Devs2")
	for _, want := range []string{
		"Rename-ADObject @__AdCommon -Identity $__g.DistinguishedName -NewName 'Devs2'",
	} {
		if !strings.Contains(rename, want) {
			t.Errorf("rename body missing %q\n%s", want, rename)
		}
	}

	resolve := buildADGroupResolveManagedByBody(adGroupTestManagerSID)
	for _, want := range []string{
		// SID form: Get-ADObject -Identity rejects SID strings on
		// the RSAT module (F01, run 2612301832), so resolution uses
		// an escaped -LDAPFilter plus the not_found null guard.
		"Get-ADObject @__AdCommon -LDAPFilter '(objectSid=" + adGroupTestManagerSID + ")'",
		"$__id = '" + adGroupTestManagerSID + "'",
		"if ($null -eq $__o) { throw ('Cannot find an object with identity: ' + $__id) }",
		"distinguished_name",
	} {
		if !strings.Contains(resolve, want) {
			t.Errorf("resolve body missing %q\n%s", want, resolve)
		}
	}
	if strings.Contains(resolve, "-Identity") {
		t.Errorf("SID resolution must not use -Identity (rejected by Get-ADObject on RSAT):\n%s", resolve)
	}

	set := buildADGroupSetBody(adGroupTestGUID, []string{"$__params['GroupScope'] = 'Universal'"})
	for _, want := range []string{
		"Set-ADGroup @__AdCommon -Identity '" + adGroupTestGUID + "' @__params",
		"$__params['GroupScope'] = 'Universal'",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("set body missing %q\n%s", want, set)
		}
	}

	clearBody := buildADGroupClearBody(adGroupTestGUID, []string{"description", "wWWHomePage", "managedBy"})
	for _, want := range []string{
		"Set-ADGroup @__AdCommon -Identity '" + adGroupTestGUID + "' -Clear @('description','wWWHomePage','managedBy')",
	} {
		if !strings.Contains(clearBody, want) {
			t.Errorf("clear body missing %q\n%s", want, clearBody)
		}
	}

	del := buildADGroupDeleteBody(adGroupTestGUID)
	if !strings.Contains(del, "Remove-ADGroup @__AdCommon -Identity '"+adGroupTestGUID+"' -Confirm:$false") {
		t.Errorf("delete body wrong:\n%s", del)
	}

	for name, body := range map[string]string{
		"read": read, "move": move, "rename": rename, "resolve": resolve,
		"set": set, "clear": clearBody, "delete": del,
	} {
		adGroupAssertSplat(t, body)
		if !strings.Contains(body, "@__AdCommon") {
			t.Errorf("%s body must splat @__AdCommon on every cmdlet", name)
		}
	}
}

// TestBuildADGroupResolveManagedByBody_FormSplit pins the managed_by
// resolution split by form (F01/F02, run 2612301832): DN and GUID
// (bare or braced) via Get-ADObject -Identity; SID and
// sAMAccountName via an escaped -LDAPFilter with the not_found null
// guard (Get-ADObject -Identity rejects SID/sAM strings on RSAT).
// The LDAPFilter branches must never use -Filter interpolation
// (ADR-0015) and must splat @__AdCommon.
func TestBuildADGroupResolveManagedByBody_FormSplit(t *testing.T) {
	const nullGuard = "if ($null -eq $__o) { throw ('Cannot find an object with identity: ' + $__id) }"
	bareGUID := "a1b2c3d4-4444-5555-6666-777788889999"
	bracedGUID := "{" + strings.ToUpper(bareGUID) + "}"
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
			identity: adGroupTestManagerDN,
			wantContains: []string{
				"Get-ADObject @__AdCommon -Identity " + psQuote(adGroupTestManagerDN),
			},
			wantNotIn:     []string{"-LDAPFilter", "Cannot find an object with identity"},
			wantNullGuard: false,
		},
		{
			name:     "bare GUID",
			identity: bareGUID,
			wantContains: []string{
				"Get-ADObject @__AdCommon -Identity " + psQuote(bareGUID),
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
			identity: adGroupTestManagerSID,
			wantContains: []string{
				"Get-ADObject @__AdCommon -LDAPFilter '(objectSid=" + adGroupTestManagerSID + ")'",
				psQuote("(objectSid=" + adGroupTestManagerSID + ")"),
				"$__id = " + psQuote(adGroupTestManagerSID),
				nullGuard,
			},
			wantNotIn:     []string{"-Identity"},
			wantNullGuard: true,
		},
		{
			name:     "sAMAccountName",
			identity: "boss",
			wantContains: []string{
				"Get-ADObject @__AdCommon -LDAPFilter '(sAMAccountName=boss)'",
				psQuote("(sAMAccountName=boss)"),
				"$__id = " + psQuote("boss"),
				nullGuard,
			},
			wantNotIn:     []string{"-Identity"},
			wantNullGuard: true,
		},
		{
			name:     "sAMAccountName with LDAP specials",
			identity: specialSAM,
			wantContains: []string{
				// *, ( and ) are RFC 4515 hex-escaped (\2a, \28, \29).
				"Get-ADObject @__AdCommon -LDAPFilter " + psQuote(specialFilter),
				`\2a`,
				`\28`,
				`\29`,
				"$__id = " + psQuote(specialSAM),
				nullGuard,
			},
			wantNotIn:     []string{"-Identity", "(sAMAccountName=" + specialSAM + ")"},
			wantNullGuard: true,
		},
		{
			name:     "padded DN",
			identity: " " + adGroupTestManagerDN + " ",
			wantContains: []string{
				"Get-ADObject @__AdCommon -Identity " + psQuote(adGroupTestManagerDN),
			},
			wantNotIn:     []string{"-LDAPFilter", "Cannot find an object with identity", psQuote(" " + adGroupTestManagerDN + " ")},
			wantNullGuard: false,
		},
		{
			name:     "padded sAMAccountName",
			identity: " boss ",
			wantContains: []string{
				"Get-ADObject @__AdCommon -LDAPFilter '(sAMAccountName=boss)'",
				psQuote("(sAMAccountName=boss)"),
				"$__id = " + psQuote("boss"),
				nullGuard,
			},
			wantNotIn:     []string{"-Identity", psQuote(" boss "), "(sAMAccountName= boss )"},
			wantNullGuard: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := buildADGroupResolveManagedByBody(tc.identity)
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
			if !strings.Contains(body, "@__AdCommon") {
				t.Errorf("body must splat @__AdCommon\n%s", body)
			}
			if !strings.Contains(body, "Emit-OK @{ distinguished_name = [string]$__o.DistinguishedName }") {
				t.Errorf("body must emit the resolved DN\n%s", body)
			}
			if strings.Contains(body, "-Filter {") {
				t.Errorf("body must never use -Filter interpolation (ADR-0015)\n%s", body)
			}
			if got := strings.Contains(body, nullGuard); got != tc.wantNullGuard {
				t.Errorf("null guard present = %v, want %v (only LDAPFilter branches)\n%s", got, tc.wantNullGuard, body)
			}
			adGroupAssertSplat(t, body)
		})
	}
}

// ---------------------------------------------------------------------------
// Update diff
// ---------------------------------------------------------------------------

func TestADGroupUpdateDiff_NoChange(t *testing.T) {
	prior := adGroupSampleState()
	params, clears, resolve := adGroupUpdateDiff(prior, adGroupInputFromState(prior))
	if len(params) != 0 || len(clears) != 0 || resolve {
		t.Errorf("no-change diff = params %v clears %v resolve %v, want all empty/false", params, clears, resolve)
	}
}

func TestADGroupUpdateDiff_SetAndClear(t *testing.T) {
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	in.Scope = "Universal"
	in.Category = adGroupStrPtr("Distribution")
	in.SamAccountName = adGroupStrPtr("devs2")
	in.DisplayName = adGroupStrPtr("Dev Team")
	in.Description = "" // clear
	in.HomePage = ""    // clear
	in.ManagedBy = ""   // clear
	params, clears, resolve := adGroupUpdateDiff(prior, in)
	joined := strings.Join(params, "\n")
	for _, want := range []string{
		"$__params['GroupScope'] = 'Universal'",
		"$__params['GroupCategory'] = 'Distribution'",
		"$__params['SamAccountName'] = 'devs2'",
		"$__params['DisplayName'] = 'Dev Team'",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("diff missing %q in %q", want, joined)
		}
	}
	if resolve {
		t.Error("empty managed_by must clear, not resolve")
	}
	wantClears := map[string]bool{"description": true, "wWWHomePage": true, "managedBy": true}
	if len(clears) != len(wantClears) {
		t.Fatalf("clears = %v, want %v", clears, wantClears)
	}
	for _, c := range clears {
		if !wantClears[c] {
			t.Errorf("unexpected clear %q", c)
		}
	}
}

func TestADGroupUpdateDiff_NonClearableOmissionIsNoDiff(t *testing.T) {
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	// Nil pointers = omitted: no set, no clear (non-clearable contract).
	in.Category = nil
	in.SamAccountName = nil
	in.DisplayName = nil
	in.Path = nil
	params, clears, resolve := adGroupUpdateDiff(prior, in)
	if len(params) != 0 || len(clears) != 0 || resolve {
		t.Errorf("omitted pointers must be no-diff: params %v clears %v resolve %v", params, clears, resolve)
	}
	// Empty-string pointers behave the same (plan conversion drops them).
	in.Category = adGroupStrPtr("")
	in.SamAccountName = adGroupStrPtr("")
	in.DisplayName = adGroupStrPtr("")
	params, clears, resolve = adGroupUpdateDiff(prior, in)
	if len(params) != 0 || len(clears) != 0 || resolve {
		t.Errorf("empty pointers must be no-diff: params %v clears %v resolve %v", params, clears, resolve)
	}
}

func TestADGroupUpdateDiff_ManagedByForms(t *testing.T) {
	prior := adGroupSampleState() // ManagedBy = adGroupTestManagerDN

	// DN spelling-only difference: no set, no resolve, no clear.
	in := adGroupInputFromState(prior)
	in.ManagedBy = "cn=boss, ou=people, dc=lab, dc=priv"
	params, clears, resolve := adGroupUpdateDiff(prior, in)
	if len(params) != 0 || len(clears) != 0 || resolve {
		t.Errorf("DN spelling-only managed_by must be a no-op in diff: %v %v resolve=%v", params, clears, resolve)
	}

	// SID/GUID/sAM forms differing as strings: deferred to resolution.
	for _, form := range []string{adGroupTestManagerSID, adGroupTestGUID, "boss"} {
		in.ManagedBy = form
		params, clears, resolve = adGroupUpdateDiff(prior, in)
		if !resolve {
			t.Errorf("managed_by form %q must defer to resolution", form)
		}
		if len(params) != 0 || len(clears) != 0 {
			t.Errorf("managed_by form %q: diff must not decide yet: %v %v", form, params, clears)
		}
	}

	// A genuinely different DN also defers (resolution confirms identity).
	in.ManagedBy = "CN=Other,OU=People,DC=lab,DC=priv"
	if _, _, resolve := adGroupUpdateDiff(prior, in); !resolve {
		t.Error("different DN manager must defer to resolution")
	}

	// Resolved-equality helper is canonical DN equality.
	if !adGroupManagedByResolvedEqual(adGroupTestManagerDN, "cn=boss,ou=people,dc=lab,dc=priv") {
		t.Error("resolved DN must compare canonically (case/spacing)")
	}
	if adGroupManagedByResolvedEqual(adGroupTestManagerDN, "") {
		t.Error("resolved DN must not equal an empty observed managedBy")
	}
	if adGroupManagedByResolvedEqual(adGroupTestManagerDN, "CN=Other,DC=lab,DC=priv") {
		t.Error("different resolved DN must not compare equal")
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestADGroupCreate_HappyPath(t *testing.T) {
	// The sample input configures a manager, so Create resolves it
	// first (call 0) and only then runs the single create script
	// with its bundled re-read (call 1).
	stub := stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"distinguished_name": adGroupTestManagerDN}),
		adGroupFinalResp(t))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), adGroupSampleInput())
	if err != nil || st == nil {
		t.Fatalf("Create: st=%v err=%v", st, err)
	}
	if st.ID != adGroupTestGUID || st.Scope != "Global" {
		t.Errorf("created state mismatch: %+v", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (managed_by resolution + create script with bundled re-read)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "Get-ADObject @__AdCommon -Identity '"+adGroupTestManagerDN+"'") {
		t.Errorf("first call must resolve the configured manager:\n%s", stub.calls[0].script)
	}
	if !strings.Contains(stub.calls[1].script, "New-ADGroup @__AdCommon @__params") {
		t.Errorf("create call script wrong:\n%s", stub.calls[1].script)
	}
	if !strings.Contains(stub.calls[1].script, "$__params['ManagedBy'] = '"+adGroupTestManagerDN+"'") {
		t.Errorf("create must pass the resolved manager DN to New-ADGroup:\n%s", stub.calls[1].script)
	}
}

func TestADGroupCreate_AlreadyExistsNoState(t *testing.T) {
	stub := stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"distinguished_name": adGroupTestManagerDN}),
		adGroupErrResp(t, "already_exists", "a group with the same sAMAccountName already exists in Active Directory; remove the conflicting group or use terraform import to bring it under management instead of creating a duplicate"))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), adGroupSampleInput())
	if st != nil {
		t.Errorf("already_exists must return nil state (no persisted duplicate), got %+v", st)
	}
	if !errors.Is(err, ErrADGroupAlreadyExists) {
		t.Fatalf("err = %v, want already_exists", err)
	}
	if len(stub.calls) != 2 {
		t.Errorf("calls = %d, want resolution + the one failed create call (no readback)", len(stub.calls))
	}
}

func TestADGroupCreate_InvalidInputNoRemoteCall(t *testing.T) {
	stub := stubADGroupQueue(t)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	in := adGroupSampleInput()
	in.Scope = ""
	if _, err := client.Create(context.Background(), in); !errors.Is(err, ErrADGroupInvalidInput) {
		t.Errorf("empty scope err = %v, want invalid_input", err)
	}
	in.Name = ""
	in.Scope = "Global"
	if _, err := client.Create(context.Background(), in); !errors.Is(err, ErrADGroupInvalidInput) {
		t.Errorf("empty name err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("invalid input must not call remotely, got %d calls", len(stub.calls))
	}
}

func TestADGroupCreate_TransportFailureReadbackReturnsObserved(t *testing.T) {
	// Create envelope fails after the object may exist (bundled re-read
	// failure): the by-sAM readback returns the observed state with the
	// classified error (ADR-0012).
	stub := stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"distinguished_name": adGroupTestManagerDN}),
		adGroupStubResponse{err: fmt.Errorf("dial tcp: connection refused")},
		adGroupFinalResp(t))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Create(context.Background(), adGroupSampleInput())
	if err == nil || st == nil {
		t.Fatalf("st=%v err=%v, want observed state + error", st, err)
	}
	if st.ID != adGroupTestGUID {
		t.Errorf("readback state ID = %q", st.ID)
	}
	if len(stub.calls) != 3 {
		t.Errorf("calls = %d, want resolution + create + readback", len(stub.calls))
	}
}

func TestADGroupCreate_ManagedByFormsResolvedAndEchoed(t *testing.T) {
	// A non-DN configured manager must be resolved to its DN before
	// New-ADGroup (the raw SID/GUID/sAM form must never reach the
	// create script), and the configured form must be echoed into
	// the returned state when the observed DN denotes that object.
	// Resolution splits by form (F01/F02, run 2612301832): GUID
	// forms (bare or braced) keep Get-ADObject -Identity, SID and
	// sAMAccountName forms use an escaped -LDAPFilter because
	// Get-ADObject -Identity rejects SID/sAM strings on RSAT.
	bareGUID := "a1b2c3d4-4444-5555-6666-777788889999"
	for _, tc := range []struct {
		form       string
		wantScript string
	}{
		{adGroupTestManagerSID, "Get-ADObject @__AdCommon -LDAPFilter '(objectSid=" + adGroupTestManagerSID + ")'"},
		{bareGUID, "Get-ADObject @__AdCommon -Identity " + psQuote(bareGUID)},
		{"boss", "Get-ADObject @__AdCommon -LDAPFilter '(sAMAccountName=boss)'"},
		{"{" + strings.ToUpper(bareGUID) + "}", "Get-ADObject @__AdCommon -Identity " + psQuote("{"+strings.ToUpper(bareGUID)+"}")},
	} {
		form := tc.form
		stub := stubADGroupQueue(t,
			adGroupOKResp(t, map[string]any{"distinguished_name": adGroupTestManagerDN}),
			adGroupFinalResp(t))
		client := newADGroupTestClient(t, ActiveDirectoryConfig{})
		in := adGroupSampleInput()
		in.ManagedBy = form
		st, err := client.Create(context.Background(), in)
		if err != nil || st == nil {
			t.Fatalf("Create with managed_by %q: st=%v err=%v", form, st, err)
		}
		if len(stub.calls) != 2 {
			t.Fatalf("managed_by %q: calls = %d, want resolution + create", form, len(stub.calls))
		}
		if !strings.Contains(stub.calls[0].script, tc.wantScript) {
			t.Errorf("managed_by %q: resolution script must contain %q:\n%s", form, tc.wantScript, stub.calls[0].script)
		}
		if !strings.Contains(stub.calls[1].script, "$__params['ManagedBy'] = "+psQuote(adGroupTestManagerDN)) {
			t.Errorf("managed_by %q: New-ADGroup must receive the resolved DN:\n%s", form, stub.calls[1].script)
		}
		if strings.Contains(stub.calls[1].script, "$__params['ManagedBy'] = "+psQuote(form)) {
			t.Errorf("managed_by %q: raw configured form must not reach New-ADGroup:\n%s", form, stub.calls[1].script)
		}
		if st.ManagedBy != form {
			t.Errorf("managed_by %q: returned ManagedBy = %q, want the configured form echoed", form, st.ManagedBy)
		}
	}
}

func TestADGroupCreate_ManagedByResolutionFailureCreatesNothing(t *testing.T) {
	stub := stubADGroupQueue(t,
		adGroupErrResp(t, "not_found", "Cannot find an object with identity: nosuchmanager"))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	in := adGroupSampleInput()
	in.ManagedBy = "nosuchmanager"
	st, err := client.Create(context.Background(), in)
	if st != nil {
		t.Errorf("resolution failure must return nil state, got %+v", st)
	}
	if !errors.Is(err, ErrADGroupNotFound) {
		t.Fatalf("err = %v, want the typed not_found resolution error", err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want only the failed resolution call", len(stub.calls))
	}
	if strings.Contains(stub.calls[0].script, "New-ADGroup") {
		t.Errorf("no group may be created with an unresolved manager:\n%s", stub.calls[0].script)
	}
}

func TestADGroupCreate_NoManagerSkipsResolution(t *testing.T) {
	stub := stubADGroupQueue(t, adGroupFinalResp(t))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	in := adGroupSampleInput()
	in.ManagedBy = ""
	st, err := client.Create(context.Background(), in)
	if err != nil || st == nil {
		t.Fatalf("Create: st=%v err=%v", st, err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want exactly the one create call (no resolution)", len(stub.calls))
	}
	if strings.Contains(stub.calls[0].script, "Get-ADObject") {
		t.Errorf("empty managed_by must not trigger a resolution call:\n%s", stub.calls[0].script)
	}
}

func TestADGroupResolveManagedBy(t *testing.T) {
	stub := stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"distinguished_name": adGroupTestManagerDN}))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	dn, err := client.ResolveManagedBy(context.Background(), adGroupTestManagerSID)
	if err != nil || dn != adGroupTestManagerDN {
		t.Fatalf("ResolveManagedBy(SID) = %q, %v", dn, err)
	}
	// SID form: escaped -LDAPFilter + null guard, never -Identity
	// (F01, run 2612301832).
	if len(stub.calls) != 1 || !strings.Contains(stub.calls[0].script, "Get-ADObject @__AdCommon -LDAPFilter '(objectSid="+adGroupTestManagerSID+")'") {
		t.Errorf("SID resolution script wrong: %+v", stub.calls)
	}

	// sAMAccountName form: same -LDAPFilter split (F02).
	stubSAM := stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"distinguished_name": adGroupTestManagerDN}))
	clientSAM := newADGroupTestClient(t, ActiveDirectoryConfig{})
	dnSAM, err := clientSAM.ResolveManagedBy(context.Background(), "boss")
	if err != nil || dnSAM != adGroupTestManagerDN {
		t.Fatalf("ResolveManagedBy(sAM) = %q, %v", dnSAM, err)
	}
	if len(stubSAM.calls) != 1 || !strings.Contains(stubSAM.calls[0].script, "Get-ADObject @__AdCommon -LDAPFilter '(sAMAccountName=boss)'") {
		t.Errorf("sAM resolution script wrong: %+v", stubSAM.calls)
	}

	stubADGroupQueue(t, adGroupErrResp(t, "not_found", "Cannot find an object"))
	client2 := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if _, err := client2.ResolveManagedBy(context.Background(), "nosuchmanager"); !errors.Is(err, ErrADGroupNotFound) {
		t.Errorf("unresolvable manager err = %v, want not_found", err)
	}

	stub3 := stubADGroupQueue(t)
	client3 := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if _, err := client3.ResolveManagedBy(context.Background(), "  "); !errors.Is(err, ErrADGroupInvalidInput) {
		t.Errorf("empty manager err = %v, want invalid_input", err)
	}
	if len(stub3.calls) != 0 {
		t.Errorf("empty manager must not call remotely, got %d calls", len(stub3.calls))
	}
}

// ---------------------------------------------------------------------------
// Read / Import / Delete
// ---------------------------------------------------------------------------

func TestADGroupRead_HappyAndNotFound(t *testing.T) {
	stub := stubADGroupQueue(t, adGroupFinalResp(t))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Read(context.Background(), adGroupTestGUID)
	if err != nil || st == nil || st.Name != "Developers" {
		t.Fatalf("Read: st=%+v err=%v", st, err)
	}
	if len(stub.calls) != 1 {
		t.Errorf("calls = %d, want 1", len(stub.calls))
	}

	stub2 := stubADGroupQueue(t, adGroupErrResp(t, "not_found", "Cannot find an object with identity"))
	client2 := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st2, err2 := client2.Read(context.Background(), adGroupTestGUID)
	if st2 != nil || err2 != nil {
		t.Errorf("not_found Read must be (nil, nil), got st=%v err=%v", st2, err2)
	}
	_ = stub2
}

func TestADGroupRead_Errors(t *testing.T) {
	stubADGroupQueue(t, adGroupErrResp(t, "permission_denied", "access is denied"))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if _, err := client.Read(context.Background(), adGroupTestGUID); !errors.Is(err, ErrADGroupPermission) {
		t.Errorf("permission Read err = %v", err)
	}

	stubADGroupQueue(t, adGroupErrResp(t, "module_missing", "__AD_MODULE_MISSING__: not installed"))
	client2 := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if _, err := client2.Read(context.Background(), adGroupTestGUID); !errors.Is(err, ErrADGroupModuleMissing) {
		t.Errorf("module_missing Read err = %v", err)
	}

	stubADGroupQueue(t)
	client3 := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if _, err := client3.Read(context.Background(), "  "); !errors.Is(err, ErrADGroupInvalidInput) {
		t.Errorf("empty identity Read err = %v, want invalid_input", err)
	}
}

func TestADGroupImport_FormsAndErrors(t *testing.T) {
	for _, identity := range []string{
		adGroupTestGUID,
		"{" + strings.ToUpper(adGroupTestGUID) + "}",
		"CN=Developers,OU=Groups,DC=lab,DC=priv",
		"developers",
		"S-1-5-21-111-222-333-1109",
	} {
		stub := stubADGroupQueue(t, adGroupFinalResp(t))
		client := newADGroupTestClient(t, ActiveDirectoryConfig{})
		st, err := client.Import(context.Background(), identity)
		if err != nil || st == nil {
			t.Fatalf("Import %q: st=%v err=%v", identity, st, err)
		}
		if st.ID != adGroupTestGUID {
			t.Errorf("Import %q: ID = %q (want normalized GUID id)", identity, st.ID)
		}
		if len(stub.calls) != 1 {
			t.Errorf("Import %q: calls = %d, want 1", identity, len(stub.calls))
		}
	}

	stubADGroupQueue(t, adGroupErrResp(t, "not_found", "Cannot find an object"))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Import(context.Background(), "nosuchgroup")
	if st != nil || !errors.Is(err, ErrADGroupNotFound) {
		t.Errorf("missing Import must be typed not_found (unlike Read): st=%v err=%v", st, err)
	}
}

func TestADGroupDelete(t *testing.T) {
	stub := stubADGroupQueue(t, adGroupOKResp(t, map[string]any{"deleted": true}))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if err := client.Delete(context.Background(), adGroupTestGUID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(stub.calls) != 1 || !strings.Contains(stub.calls[0].script, "Remove-ADGroup @__AdCommon") {
		t.Errorf("delete script wrong: %+v", stub.calls)
	}

	// not_found is success.
	stubADGroupQueue(t, adGroupErrResp(t, "not_found", "Cannot find an object"))
	client2 := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if err := client2.Delete(context.Background(), adGroupTestGUID); err != nil {
		t.Errorf("Delete not_found = %v, want nil (already gone)", err)
	}

	// Other errors surface.
	stubADGroupQueue(t, adGroupErrResp(t, "permission_denied", "access is denied"))
	client3 := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if err := client3.Delete(context.Background(), adGroupTestGUID); !errors.Is(err, ErrADGroupPermission) {
		t.Errorf("Delete permission err = %v", err)
	}
}

// ---------------------------------------------------------------------------
// Update flows
// ---------------------------------------------------------------------------

// adGroupCallKinds classifies each recorded call by the cmdlet it
// invokes, for phase-order assertions.
func adGroupCallKinds(stub *adGroupQueueStub) []string {
	var out []string
	for _, c := range stub.calls {
		switch {
		case strings.Contains(c.script, "Move-ADObject"):
			out = append(out, "move")
		case strings.Contains(c.script, "Rename-ADObject"):
			out = append(out, "rename")
		case strings.Contains(c.script, "Get-ADObject"):
			out = append(out, "resolve_managed_by")
		case strings.Contains(c.script, "Set-ADGroup") && strings.Contains(c.script, "-Clear"):
			out = append(out, "clear")
		case strings.Contains(c.script, "Set-ADGroup"):
			out = append(out, "set")
		case strings.Contains(c.script, "Get-ADGroup"):
			out = append(out, "read")
		default:
			out = append(out, "?")
		}
	}
	return out
}

func TestADGroupUpdate_HappyPathOrder(t *testing.T) {
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	in.Path = adGroupStrPtr("OU=Other,DC=lab,DC=priv")     // move
	in.Name = "Devs Renamed"                               // rename
	in.Scope = "Universal"                                 // set
	in.Category = adGroupStrPtr("Distribution")            // set
	in.Description = "new desc"                            // set
	in.HomePage = ""                                       // clear
	in.ManagedBy = "CN=OtherBoss,OU=People,DC=lab,DC=priv" // resolve -> set

	final := adGroupPayloadWith(map[string]any{
		"distinguished_name": "CN=Devs Renamed,OU=Other,DC=lab,DC=priv",
		"name":               "Devs Renamed",
		"group_scope":        "Universal",
		"group_category":     "Distribution",
		"description":        "new desc",
		"home_page":          "",
		"managed_by":         "CN=OtherBoss,OU=People,DC=lab,DC=priv",
	})
	stub := stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"moved": true}),
		adGroupOKResp(t, map[string]any{"renamed": true}),
		adGroupOKResp(t, map[string]any{"distinguished_name": "CN=OtherBoss,OU=People,DC=lab,DC=priv"}),
		adGroupOKResp(t, map[string]any{"set": true}),
		adGroupOKResp(t, map[string]any{"cleared": true}),
		adGroupOKResp(t, final),
	)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, in)
	if err != nil || st == nil {
		t.Fatalf("Update: st=%v err=%v", st, err)
	}
	if st.Scope != "Universal" || st.Category != "Distribution" || st.Path != "OU=Other,DC=lab,DC=priv" {
		t.Errorf("final state mismatch: %+v", st)
	}
	wantOrder := []string{"move", "rename", "resolve_managed_by", "set", "clear", "read"}
	gotOrder := adGroupCallKinds(stub)
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("phase order = %v, want %v", gotOrder, wantOrder)
	}
	// The Set call carries the resolved manager DN.
	setScript := stub.calls[3].script
	if !strings.Contains(setScript, "ManagedBy") || !strings.Contains(setScript, "CN=OtherBoss,OU=People,DC=lab,DC=priv") {
		t.Errorf("set script must carry resolved ManagedBy DN:\n%s", setScript)
	}
	if !strings.Contains(setScript, "GroupScope") || !strings.Contains(setScript, "'Universal'") {
		t.Errorf("set script missing GroupScope:\n%s", setScript)
	}
	clearScript := stub.calls[4].script
	if !strings.Contains(clearScript, "-Clear") || !strings.Contains(clearScript, "wWWHomePage") {
		t.Errorf("clear script wrong:\n%s", clearScript)
	}
}

func TestADGroupUpdate_NoChangeOnlyReads(t *testing.T) {
	prior := adGroupSampleState()
	stub := stubADGroupQueue(t, adGroupFinalResp(t))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, adGroupInputFromState(prior))
	if err != nil || st == nil {
		t.Fatalf("Update no-change: st=%v err=%v", st, err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want only the final read\nkinds=%v", len(stub.calls), adGroupCallKinds(stub))
	}
}

func TestADGroupUpdate_ManagedByResolutionSameObjectIgnoresDiffAndEchoes(t *testing.T) {
	prior := adGroupSampleState() // observed ManagedBy = DN
	// Configured as SID denoting the same manager object.
	in := adGroupInputFromState(prior)
	in.ManagedBy = adGroupTestManagerSID

	stub := stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"distinguished_name": adGroupTestManagerDN}),
		adGroupFinalResp(t),
	)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, in)
	if err != nil || st == nil {
		t.Fatalf("Update: st=%v err=%v", st, err)
	}
	// No Set-ADGroup call: resolution proved same object -> diff ignored.
	wantOrder := []string{"resolve_managed_by", "read"}
	if got := adGroupCallKinds(stub); strings.Join(got, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("calls = %v, want %v (no set)", got, wantOrder)
	}
	// SID update resolution uses the objectSid -LDAPFilter (F01).
	if len(stub.calls) > 0 && !strings.Contains(stub.calls[0].script, "Get-ADObject @__AdCommon -LDAPFilter '(objectSid="+adGroupTestManagerSID+")'") {
		t.Errorf("call 0 script must be the objectSid LDAPFilter resolution:\n%s", stub.calls[0].script)
	}
	// Configured form echoed into the returned state.
	if st.ManagedBy != adGroupTestManagerSID {
		t.Errorf("ManagedBy = %q, want configured SID form echoed %q", st.ManagedBy, adGroupTestManagerSID)
	}
}

func TestADGroupUpdate_ManagedByDNSpellingNeedsNoResolveOrSet(t *testing.T) {
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	in.ManagedBy = "cn=boss, ou=people, dc=lab, dc=priv" // spelling-only

	stub := stubADGroupQueue(t, adGroupFinalResp(t))
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, in)
	if err != nil || st == nil {
		t.Fatalf("Update: st=%v err=%v", st, err)
	}
	if len(stub.calls) != 1 {
		t.Errorf("calls = %d, want only final read (no resolve, no set)\nkinds=%v", len(stub.calls), adGroupCallKinds(stub))
	}
}

func TestADGroupUpdate_InvalidPreconditions(t *testing.T) {
	stub := stubADGroupQueue(t)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	if _, err := client.Update(context.Background(), adGroupTestGUID, nil, adGroupSampleInput()); !errors.Is(err, ErrADGroupInvalidInput) {
		t.Errorf("nil prior err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("invalid precondition must not call remotely, got %d calls", len(stub.calls))
	}
}

func TestADGroupUpdate_ScopeRefusalStopsAndReturnsObserved(t *testing.T) {
	// A refused scope conversion (Set-ADGroup fails invalid_input) is a
	// typed error with the observed state — never a replacement.
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	in.Scope = "DomainLocal" // Global -> DomainLocal with nested members: refused by AD
	in.Description = "must not be applied after the failed set"

	stub := stubADGroupQueue(t,
		adGroupErrResp(t, "invalid_input", "the group scope conversion is not permitted"),
		adGroupFinalResp(t), // observedOrErr readback
	)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, in)
	if !errors.Is(err, ErrADGroupInvalidInput) {
		t.Fatalf("err = %v, want invalid_input (typed scope refusal)", err)
	}
	if st == nil || st.ID != adGroupTestGUID {
		t.Fatalf("observed state = %+v, want the group read back", st)
	}
	wantOrder := []string{"set", "read"}
	if got := adGroupCallKinds(stub); strings.Join(got, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("calls = %v, want %v (stop on failure; no clear phase)", got, wantOrder)
	}
}

func TestADGroupUpdate_MoveFailureStopsWithObserved(t *testing.T) {
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	in.Path = adGroupStrPtr("OU=Missing,DC=lab,DC=priv")
	in.Name = "Never Renamed"

	stub := stubADGroupQueue(t,
		adGroupErrResp(t, "invalid_input", "target path does not exist"),
		adGroupFinalResp(t), // observed readback (prior location)
	)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, in)
	if err == nil || st == nil {
		t.Fatalf("st=%v err=%v, want observed state + error", st, err)
	}
	if !errors.Is(err, ErrADGroupInvalidInput) {
		t.Errorf("err kind = %v, want invalid_input", err)
	}
	wantOrder := []string{"move", "read"}
	if got := adGroupCallKinds(stub); strings.Join(got, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("calls = %v, want %v (rename/set never ran)", got, wantOrder)
	}
}

func TestADGroupUpdate_ManagedByResolveFailureStopsBeforeSet(t *testing.T) {
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	in.ManagedBy = "nosuchmanager"
	in.Description = "new desc" // would be in the same Set call

	stub := stubADGroupQueue(t,
		adGroupErrResp(t, "not_found", "Cannot find an object with identity: nosuchmanager"),
		adGroupFinalResp(t),
	)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, in)
	if !errors.Is(err, ErrADGroupNotFound) {
		t.Fatalf("err = %v, want not_found from resolution", err)
	}
	if st == nil {
		t.Fatal("want observed state alongside the resolution error (ADR-0012)")
	}
	wantOrder := []string{"resolve_managed_by", "read"}
	if got := adGroupCallKinds(stub); strings.Join(got, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("calls = %v, want %v (Set never ran)", got, wantOrder)
	}
	// sAM update resolution uses the sAMAccountName -LDAPFilter (F02).
	if len(stub.calls) > 0 && !strings.Contains(stub.calls[0].script, "Get-ADObject @__AdCommon -LDAPFilter '(sAMAccountName=nosuchmanager)'") {
		t.Errorf("call 0 script must be the sAMAccountName LDAPFilter resolution:\n%s", stub.calls[0].script)
	}
}

func TestADGroupUpdate_FinalReadFailureReturnsObserved(t *testing.T) {
	prior := adGroupSampleState()
	in := adGroupInputFromState(prior)
	in.Description = "changed"

	stubADGroupQueue(t,
		adGroupOKResp(t, map[string]any{"set": true}),
		adGroupErrResp(t, "server_unreachable", "unable to contact the server"),
		adGroupFinalResp(t), // observedOrErr's own readback succeeds
	)
	client := newADGroupTestClient(t, ActiveDirectoryConfig{})
	st, err := client.Update(context.Background(), adGroupTestGUID, prior, in)
	if err == nil || st == nil {
		t.Fatalf("st=%v err=%v, want observed state + classified error", st, err)
	}
	if !errors.Is(err, ErrADGroupServerUnreachable) {
		t.Errorf("err = %v, want server_unreachable from the failed final read", err)
	}
}
