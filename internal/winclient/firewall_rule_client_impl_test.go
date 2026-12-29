// Package winclient — unit tests for FirewallRuleClient.
//
// Tests stub the package-level runPowerShell seam (shared with service.go)
// so no real SSH connection is needed. Coverage targets:
//
//   - FirewallRuleError: Error(), Unwrap(), Is(), NewFirewallRuleError, IsFirewallRuleError
//   - mapFirewallKind: all known kinds + unknown fallback
//   - checkWritableStore: GroupPolicy / RSOP → error; writable stores → nil
//   - normaliseStrArr: nil/empty → ["Any"], non-empty → pass-through
//   - buildFirewallParams: create/update variants, optional fields, group only on create
//   - parseFirewallRuleState: null data → (nil,nil), valid JSON, invalid JSON, fallback store
//   - runFirewallEnvelope: transport error, ctx cancelled, missing JSON, bad JSON, Emit-Err
//   - Create: happy path (create + auto-read), already_exists, read_only_store, transport
//   - Read: happy path, not-found (null data), permission error
//   - Update: happy path (update + auto-read), not_found, read_only_store
//   - Delete: happy path, idempotent (not_found), read_only_store, transport error
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Firewall-specific test helpers
// ---------------------------------------------------------------------------

// frNewClient returns a *FirewallRuleClient for tests.
func frNewClient(t *testing.T) *FirewallRuleClient {
	t.Helper()
	c, err := New(Config{Host: "winfw01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewFirewallRuleClient(c)
}

// frOK returns a JSON ok-envelope whose data field is the supplied value.
func frOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("frOK marshal: %v", err)
	}
	return string(b) + "\n"
}

// frOKNull returns a JSON ok-envelope with data=null (rule absent in Read).
func frOKNull() string { return `{"ok":true,"data":null}` + "\n" }

// frErr returns a JSON error-envelope for the given kind/message.
func frErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok": false, "kind": kind, "message": msg, "context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("frErr marshal: %v", err)
	}
	return string(b) + "\n"
}

// testFRStateData is a minimal valid FirewallRuleState JSON payload.
var testFRStateData = map[string]any{
	"name":                  "TEST-RULE-01",
	"display_name":          "Test Firewall Rule",
	"description":           "A test rule",
	"enabled":               true,
	"direction":             "Inbound",
	"action":                "Allow",
	"profile":               []string{"Domain"},
	"edge_traversal_policy": "Block",
	"group":                 "TestGroup",
	"policy_store":          "PersistentStore",
	"protocol":              "TCP",
	"local_port":            []string{"443"},
	"remote_port":           []string{"Any"},
	"local_address":         []string{"Any"},
	"remote_address":        []string{"Any"},
	"program":               "Any",
	"service":               "Any",
	"interface_type":        "Any",
}

// frResponse captures one stubbed PS call's output.
type frResponse struct {
	stdout string
	stderr string
	err    error
}

// frStubSequence stubs runPowerShell with a fixed ordered list of responses.
// After the last one, every subsequent call replays the last entry.
// Returns a restore closure that must be deferred.
func frStubSequence(responses []frResponse) func() {
	i := 0
	return stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		r := responses[i]
		if i < len(responses)-1 {
			i++
		}
		return r.stdout, r.stderr, r.err
	})
}

// ---------------------------------------------------------------------------
// FirewallRuleError
// ---------------------------------------------------------------------------

func TestFirewallRuleError_ErrorWithCause(t *testing.T) {
	cause := errors.New("boom")
	e := NewFirewallRuleError(FirewallRuleErrorPermission, "access denied", cause,
		map[string]string{"host": "win01"})
	msg := e.Error()
	if !strings.Contains(msg, "permission_denied") {
		t.Errorf("missing kind: %q", msg)
	}
	if !strings.Contains(msg, "access denied") {
		t.Errorf("missing message: %q", msg)
	}
	if !strings.Contains(msg, "boom") {
		t.Errorf("missing cause: %q", msg)
	}
}

func TestFirewallRuleError_ErrorNoCause(t *testing.T) {
	e := NewFirewallRuleError(FirewallRuleErrorNotFound, "not found", nil, nil)
	msg := e.Error()
	if strings.Contains(msg, "<nil>") {
		t.Errorf("nil cause should not appear in Error(): %q", msg)
	}
	if !strings.Contains(msg, "not_found") {
		t.Errorf("missing kind: %q", msg)
	}
}

func TestFirewallRuleError_Unwrap(t *testing.T) {
	cause := errors.New("transport")
	e := NewFirewallRuleError(FirewallRuleErrorUnknown, "msg", cause, nil)
	if !errors.Is(e, cause) {
		t.Error("Unwrap should return the cause")
	}
	e2 := NewFirewallRuleError(FirewallRuleErrorUnknown, "msg", nil, nil)
	if e2.Unwrap() != nil {
		t.Error("Unwrap with no cause should return nil")
	}
}

func TestFirewallRuleError_Is_SameKind(t *testing.T) {
	e := NewFirewallRuleError(FirewallRuleErrorNotFound, "x", nil, nil)
	if !errors.Is(e, ErrFirewallRuleNotFound) {
		t.Error("errors.Is should match on same kind")
	}
}

func TestFirewallRuleError_Is_DifferentKind(t *testing.T) {
	e := NewFirewallRuleError(FirewallRuleErrorNotFound, "x", nil, nil)
	if errors.Is(e, ErrFirewallRulePermission) {
		t.Error("errors.Is should NOT match across different kinds")
	}
}

func TestFirewallRuleError_Is_NotFirewallError(t *testing.T) {
	e := NewFirewallRuleError(FirewallRuleErrorNotFound, "x", nil, nil)
	if e.Is(errors.New("plain")) {
		t.Error("Is should return false for non-FirewallRuleError targets")
	}
}

func TestNewFirewallRuleError_Context(t *testing.T) {
	ctx := map[string]string{"rule": "RULE-01", "host": "winfw01"}
	e := NewFirewallRuleError(FirewallRuleErrorInvalidInput, "bad param", nil, ctx)
	if e.Kind != FirewallRuleErrorInvalidInput {
		t.Errorf("kind = %q", e.Kind)
	}
	if e.Context["rule"] != "RULE-01" {
		t.Error("context not preserved")
	}
}

func TestIsFirewallRuleError_Match(t *testing.T) {
	e := NewFirewallRuleError(FirewallRuleErrorAlreadyExists, "dup", nil, nil)
	if !IsFirewallRuleError(e, FirewallRuleErrorAlreadyExists) {
		t.Error("should match on kind")
	}
}

func TestIsFirewallRuleError_WrongKind(t *testing.T) {
	e := NewFirewallRuleError(FirewallRuleErrorAlreadyExists, "dup", nil, nil)
	if IsFirewallRuleError(e, FirewallRuleErrorNotFound) {
		t.Error("should NOT match on wrong kind")
	}
}

func TestIsFirewallRuleError_PlainError(t *testing.T) {
	if IsFirewallRuleError(errors.New("plain"), FirewallRuleErrorNotFound) {
		t.Error("plain error should return false")
	}
}

func TestSentinels_AllKinds(t *testing.T) {
	cases := []struct {
		sentinel *FirewallRuleError
		kind     FirewallRuleErrorKind
	}{
		{ErrFirewallRuleNotFound, FirewallRuleErrorNotFound},
		{ErrFirewallRuleAlreadyExists, FirewallRuleErrorAlreadyExists},
		{ErrFirewallRulePermission, FirewallRuleErrorPermission},
		{ErrFirewallRuleReadOnlyStore, FirewallRuleErrorReadOnlyStore},
		{ErrFirewallRuleInvalidInput, FirewallRuleErrorInvalidInput},
		{ErrFirewallRuleUnknown, FirewallRuleErrorUnknown},
		{ErrFirewallRuleMgmtAtRisk, FirewallRuleErrorMgmtAtRisk},
		{ErrFirewallRuleMgmtUnknown, FirewallRuleErrorMgmtUnknown},
	}
	for _, tc := range cases {
		e := NewFirewallRuleError(tc.kind, "msg", nil, nil)
		if !errors.Is(e, tc.sentinel) {
			t.Errorf("errors.Is(kind=%q) failed", tc.kind)
		}
	}
}

// ---------------------------------------------------------------------------
// mapFirewallKind
// ---------------------------------------------------------------------------

func TestMapFirewallKind_Known(t *testing.T) {
	cases := map[string]FirewallRuleErrorKind{
		"not_found":         FirewallRuleErrorNotFound,
		"already_exists":    FirewallRuleErrorAlreadyExists,
		"permission_denied": FirewallRuleErrorPermission,
		"read_only_store":   FirewallRuleErrorReadOnlyStore,
		"invalid_input":     FirewallRuleErrorInvalidInput,
	}
	for in, want := range cases {
		if got := mapFirewallKind(in); got != want {
			t.Errorf("mapFirewallKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMapFirewallKind_Unknown(t *testing.T) {
	for _, in := range []string{"", "weird", "UNKNOWN"} {
		if got := mapFirewallKind(in); got != FirewallRuleErrorUnknown {
			t.Errorf("mapFirewallKind(%q) = %q, want unknown", in, got)
		}
	}
}

// ---------------------------------------------------------------------------
// checkWritableStore
// ---------------------------------------------------------------------------

func TestCheckWritableStore_GroupPolicy(t *testing.T) {
	err := checkWritableStore("GroupPolicy")
	if err == nil {
		t.Fatal("expected error for GroupPolicy")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
		t.Errorf("expected read_only_store, got %v", err)
	}
}

func TestCheckWritableStore_RSOP(t *testing.T) {
	err := checkWritableStore("RSOP")
	if err == nil {
		t.Fatal("expected error for RSOP")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
		t.Errorf("expected read_only_store, got %v", err)
	}
	if !strings.Contains(err.Error(), "RSOP") {
		t.Errorf("error should mention 'RSOP': %v", err)
	}
}

func TestCheckWritableStore_Writable(t *testing.T) {
	for _, store := range []string{"PersistentStore", "ActiveStore", "SystemDefaults", ""} {
		if err := checkWritableStore(store); err != nil {
			t.Errorf("checkWritableStore(%q) unexpected error: %v", store, err)
		}
	}
}

// ---------------------------------------------------------------------------
// ValidateFirewallRuleName (#543)
// ---------------------------------------------------------------------------

func TestValidateFirewallRuleName(t *testing.T) {
	valid := []string{
		"tf-acc-fw-allow-8080",
		"TEST-RULE-01",
		"{8B2C4D6E-1234-4ABC-9DEF-0123456789AB}",
		"My Rule 1",
	}
	for _, n := range valid {
		if err := ValidateFirewallRuleName(n); err != nil {
			t.Errorf("name %q should be valid, got %v", n, err)
		}
	}
	invalid := []string{
		"ZZZ*", "a?b", "[abc]", "a[b", "a]b", "*", "?", "[]", "a*b?c[d]",
		// Backtick is the PowerShell wildcard escape character (#543 rev.1).
		"a`b", "`id`", "`*",
	}
	for _, n := range invalid {
		err := ValidateFirewallRuleName(n)
		if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("name %q should yield invalid_input, got %v", n, err)
		}
		if !errors.Is(err, ErrFirewallRuleInvalidInput) {
			t.Errorf("name %q should match ErrFirewallRuleInvalidInput, got %v", n, err)
		}
	}
}

// ---------------------------------------------------------------------------
// normaliseStrArr
// ---------------------------------------------------------------------------

func TestNormaliseStrArr_Nil(t *testing.T) {
	got := normaliseStrArr(nil)
	if len(got) != 1 || got[0] != "Any" {
		t.Errorf("nil → %v, want [Any]", got)
	}
}

func TestNormaliseStrArr_Empty(t *testing.T) {
	got := normaliseStrArr([]string{})
	if len(got) != 1 || got[0] != "Any" {
		t.Errorf("empty → %v, want [Any]", got)
	}
}

func TestNormaliseStrArr_NonEmpty(t *testing.T) {
	in := []string{"TCP", "UDP"}
	got := normaliseStrArr(in)
	if len(got) != 2 || got[0] != "TCP" || got[1] != "UDP" {
		t.Errorf("non-empty → %v, want %v", got, in)
	}
}

func TestNormaliseFirewallAddress(t *testing.T) {
	for _, tt := range []struct {
		input string
		want  string
	}{
		{input: "198.51.100.0/255.255.255.0", want: "198.51.100.0/24"},
		{input: "198.51.100.7/255.255.255.0", want: "198.51.100.7/24"},
		{input: "192.0.2.0/24", want: "192.0.2.0/24"},
		{input: "2001:db8::/64", want: "2001:db8::/64"},
		{input: "Any", want: "Any"},
		{input: "LocalSubnet", want: "LocalSubnet"},
		{input: "198.51.100.0/255.0.255.0", want: "198.51.100.0/255.0.255.0"},
	} {
		t.Run(tt.input, func(t *testing.T) {
			if got := normaliseFirewallAddress(tt.input); got != tt.want {
				t.Errorf("normaliseFirewallAddress(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// buildFirewallParams
// ---------------------------------------------------------------------------

func TestBuildFirewallParams_CreateMinimal(t *testing.T) {
	input := FirewallRuleInput{
		Name:        "RULE-MIN",
		DisplayName: "Minimal Rule",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	got := buildFirewallParams("create", "RULE-MIN", "PersistentStore", input)
	for _, want := range []string{
		"'RULE-MIN'", "'PersistentStore'", "'Minimal Rule'", "'Inbound'", "'Allow'",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in params:\n%s", want, got)
		}
	}
}

func TestBuildFirewallParams_CreateWithOptionalFields(t *testing.T) {
	enabled := true
	input := FirewallRuleInput{
		Name:                "RULE-ALL",
		DisplayName:         "Full Rule",
		Description:         "My description",
		Enabled:             &enabled,
		Direction:           "Outbound",
		Action:              "Block",
		Profile:             []string{"Domain", "Private"},
		EdgeTraversalPolicy: "Allow",
		Group:               "MyGroup",
		PolicyStore:         "PersistentStore",
		Protocol:            "TCP",
		LocalPort:           []string{"80", "443"},
		RemotePort:          []string{"Any"},
		LocalAddress:        []string{"192.168.1.0/24"},
		RemoteAddress:       []string{"Any"},
		Program:             `C:\App\app.exe`,
		Service:             "MyService",
		InterfaceType:       "Wired",
	}
	got := buildFirewallParams("create", "RULE-ALL", "PersistentStore", input)

	for _, want := range []string{
		"'My description'",
		"Enabled = 'True'",
		"@('Domain','Private')",
		"'MyGroup'",
		"'TCP'",
		"@('443','80')",
		"'MyService'",
		"'Wired'",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in params:\n%s", want, got)
		}
	}
}

func TestBuildFirewallParams_UpdateNoGroup(t *testing.T) {
	input := FirewallRuleInput{
		Name:        "RULE-UPD",
		DisplayName: "Updated Rule",
		Direction:   "Inbound",
		Action:      "Allow",
		Group:       "ShouldBeIgnored",
		PolicyStore: "PersistentStore",
	}
	got := buildFirewallParams("update", "RULE-UPD", "PersistentStore", input)
	if strings.Contains(got, "ShouldBeIgnored") {
		t.Error("Group must NOT be included in Update params")
	}
	if !strings.Contains(got, "NewDisplayName = 'Updated Rule'") {
		t.Errorf("Update must use NewDisplayName when selecting by Name:\n%s", got)
	}
	if strings.Contains(got, "  DisplayName =") {
		t.Errorf("Update must not use DisplayName with Name (different parameter set):\n%s", got)
	}
}

func TestBuildFirewallParams_EnabledFalse(t *testing.T) {
	disabled := false
	input := FirewallRuleInput{
		Name:        "RULE-DIS",
		DisplayName: "Disabled Rule",
		Enabled:     &disabled,
		Direction:   "Inbound",
		Action:      "Block",
		PolicyStore: "PersistentStore",
	}
	got := buildFirewallParams("create", "RULE-DIS", "PersistentStore", input)
	if !strings.Contains(got, "Enabled = 'False'") {
		t.Errorf("expected Enabled = 'False' for Enabled=false: %s", got)
	}
}

func TestBuildFirewallParams_NilEnabled(t *testing.T) {
	input := FirewallRuleInput{
		Name:        "RULE-NOENA",
		DisplayName: "No Enabled Field",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	got := buildFirewallParams("create", "RULE-NOENA", "PersistentStore", input)
	// No "Enabled =" key must appear when Enabled is nil.
	if strings.Contains(got, "Enabled =") {
		t.Error("nil Enabled should not add Enabled key to params")
	}
}

// ---------------------------------------------------------------------------
// parseFirewallRuleState
// ---------------------------------------------------------------------------

func TestParseFirewallRuleState_Null(t *testing.T) {
	resp := &psResponse{OK: true, Data: json.RawMessage("null")}
	state, err := parseFirewallRuleState(resp, "PersistentStore")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state != nil {
		t.Errorf("expected nil state, got %+v", state)
	}
}

func TestParseFirewallRuleState_NilData(t *testing.T) {
	resp := &psResponse{OK: true, Data: nil}
	state, err := parseFirewallRuleState(resp, "PersistentStore")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state != nil {
		t.Errorf("expected nil state, got %+v", state)
	}
}

func TestParseFirewallRuleState_Valid(t *testing.T) {
	raw, err := json.Marshal(testFRStateData)
	if err != nil {
		t.Fatalf("marshal testFRStateData: %v", err)
	}
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	state, err := parseFirewallRuleState(resp, "PersistentStore")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if state.Name != "TEST-RULE-01" {
		t.Errorf("Name = %q", state.Name)
	}
	if state.Direction != "Inbound" {
		t.Errorf("Direction = %q", state.Direction)
	}
	if state.Action != "Allow" {
		t.Errorf("Action = %q", state.Action)
	}
	if len(state.Profile) != 1 || state.Profile[0] != "Domain" {
		t.Errorf("Profile = %v", state.Profile)
	}
	if len(state.LocalPort) != 1 || state.LocalPort[0] != "443" {
		t.Errorf("LocalPort = %v", state.LocalPort)
	}
	if len(state.RemotePort) == 0 {
		t.Error("RemotePort should not be empty (normalised to [Any])")
	}
}

func TestParseFirewallRuleState_NormalisesDottedIPv4Mask(t *testing.T) {
	data := testFRStateData
	dataCopy := make(map[string]any, len(data))
	for key, value := range data {
		dataCopy[key] = value
	}
	dataCopy["remote_address"] = []string{"198.51.100.0/255.255.255.0"}
	raw, err := json.Marshal(dataCopy)
	if err != nil {
		t.Fatalf("marshal firewall state: %v", err)
	}
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	state, err := parseFirewallRuleState(resp, "PersistentStore")
	if err != nil {
		t.Fatalf("parseFirewallRuleState: %v", err)
	}
	if len(state.RemoteAddress) != 1 || state.RemoteAddress[0] != "198.51.100.0/24" {
		t.Errorf("RemoteAddress = %v, want [198.51.100.0/24]", state.RemoteAddress)
	}
}

func TestParseFirewallRuleState_InvalidJSON(t *testing.T) {
	resp := &psResponse{OK: true, Data: json.RawMessage(`{not valid json`)}
	_, err := parseFirewallRuleState(resp, "PersistentStore")
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

func TestParseFirewallRuleState_FallbackPolicyStore(t *testing.T) {
	data := map[string]any{
		"name":                  "R",
		"display_name":          "R",
		"description":           "",
		"enabled":               true,
		"direction":             "Inbound",
		"action":                "Allow",
		"profile":               []string{"Any"},
		"edge_traversal_policy": "Block",
		"group":                 "",
		"protocol":              "Any",
		"local_port":            []string{"Any"},
		"remote_port":           []string{"Any"},
		"local_address":         []string{"Any"},
		"remote_address":        []string{"Any"},
		"program":               "Any",
		"service":               "Any",
		"interface_type":        "Any",
		// policy_store intentionally absent to test fallback
	}
	raw, _ := json.Marshal(data)
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	state, err := parseFirewallRuleState(resp, "ActiveStore")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.PolicyStore != "ActiveStore" {
		t.Errorf("PolicyStore fallback = %q, want ActiveStore", state.PolicyStore)
	}
}

// ---------------------------------------------------------------------------
// runFirewallEnvelope error paths
// ---------------------------------------------------------------------------

func TestRunFirewallEnvelope_TransportError(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "SSH error", errors.New("connection refused")
	})()

	_, err := fw.runFirewallEnvelope(context.Background(), "Read", "RULE", "script")
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

func TestRunFirewallEnvelope_CtxCancelled(t *testing.T) {
	fw := frNewClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("context cancelled")
	})()

	_, err := fw.runFirewallEnvelope(ctx, "Read", "RULE", "script")
	if err == nil {
		t.Fatal("expected error for cancelled ctx")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestRunFirewallEnvelope_MissingJSON(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "no json here\n", "", nil
	})()

	_, err := fw.runFirewallEnvelope(context.Background(), "Read", "RULE", "script")
	if err == nil {
		t.Fatal("expected error for missing JSON")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestRunFirewallEnvelope_BadJSON(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "{not valid json}\n", "", nil
	})()

	_, err := fw.runFirewallEnvelope(context.Background(), "Read", "RULE", "script")
	if err == nil {
		t.Fatal("expected error for bad JSON")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestRunFirewallEnvelope_ErrorResponse(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frErr(t, "permission_denied", "access denied"), "", nil
	})()

	_, err := fw.runFirewallEnvelope(context.Background(), "Read", "RULE", "script")
	if err == nil {
		t.Fatal("expected error for Emit-Err response")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestFirewallCreate_HappyPath(t *testing.T) {
	fw := frNewClient(t)

	stateJSON := frOK(t, testFRStateData)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, nil)}, // create script: Emit-OK $null
		{stdout: stateJSON},    // read script: Emit-OK $state
	})()

	input := FirewallRuleInput{
		Name:        "TEST-RULE-01",
		DisplayName: "Test Firewall Rule",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	state, err := fw.Create(context.Background(), input)
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if state.Name != "TEST-RULE-01" {
		t.Errorf("Name = %q", state.Name)
	}
	if state.Direction != "Inbound" {
		t.Errorf("Direction = %q", state.Direction)
	}
}

func TestFirewallCreate_AlreadyExists(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frErr(t, "already_exists", "rule already exists"), "", nil
	})()

	input := FirewallRuleInput{
		Name:        "EXISTING-RULE",
		DisplayName: "Rule",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	_, err := fw.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorAlreadyExists) {
		t.Errorf("expected already_exists, got %v", err)
	}
}

func TestFirewallCreate_ReadOnlyStore_GroupPolicy(t *testing.T) {
	fw := frNewClient(t)
	called := false
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()

	input := FirewallRuleInput{
		Name:        "R",
		DisplayName: "R",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "GroupPolicy",
	}
	_, err := fw.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected error for read-only store")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
		t.Errorf("expected read_only_store, got %v", err)
	}
	if called {
		t.Error("runPowerShell should not be called for read-only store")
	}
}

func TestFirewallCreate_RSOP_ReadOnly(t *testing.T) {
	fw := frNewClient(t)
	input := FirewallRuleInput{
		Name:        "R",
		DisplayName: "R",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "RSOP",
	}
	_, err := fw.Create(context.Background(), input)
	if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
		t.Errorf("expected read_only_store for RSOP, got %v", err)
	}
}

func TestFirewallCreate_TransportError(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("connection lost")
	})()

	input := FirewallRuleInput{
		Name:        "R",
		DisplayName: "R",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	_, err := fw.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestFirewallCreate_InvalidInput(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frErr(t, "invalid_input", "invalid argument"), "", nil
	})()

	input := FirewallRuleInput{
		Name:        "R",
		DisplayName: "R",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	_, err := fw.Create(context.Background(), input)
	if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
		t.Errorf("expected invalid_input, got %v", err)
	}
}

func TestFirewallCreate_WildcardName_RejectedBeforeDispatch(t *testing.T) {
	// #543: a wildcard name must be refused before any script is built or
	// dispatched, so -Name can never expand to unmanaged rules.
	fw := frNewClient(t)
	called := false
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()

	input := FirewallRuleInput{
		Name:        "ZZZ*",
		DisplayName: "R",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	_, err := fw.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected error for wildcard name")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
		t.Errorf("expected invalid_input, got %v", err)
	}
	if called {
		t.Error("runPowerShell should not be called for wildcard name")
	}
}

// ---------------------------------------------------------------------------
// Post-create/update read-back failure (#633, ADR-0012): the mutating
// script succeeded, so Create/Update must return a synthetic state
// projected from the input together with a wrapped read-back error —
// never (nil, err) (orphan) and never (nil, nil) (provider panic).
// Failures before the mutating script succeeds stay (nil, err).
// ---------------------------------------------------------------------------

func TestFirewallCreate_ReadBackFailure_ReturnsSyntheticState(t *testing.T) {
	// C1 (winclient half): create script succeeds, read-back fails.
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, nil)}, // create script: Emit-OK $null
		{stdout: frErr(t, "permission_denied", "access denied on read-back")},
	})()

	enabled := true
	input := FirewallRuleInput{
		Name:        "tfacc-633-rule",
		DisplayName: "TFACC 633 Rule",
		Description: "created, then read-back fails",
		Enabled:     &enabled,
		Direction:   "Inbound",
		Action:      "Allow",
		Profile:     []string{"Domain"},
		// EdgeTraversalPolicy intentionally empty: synthetic must
		// project the host default "Block", never "".
		Group:       "TfaccGroup",
		PolicyStore: "PersistentStore",
		Protocol:    "tcp", // canonicalises to TCP
		LocalPort:   []string{"8443"},
		// RemotePort/LocalAddress/RemoteAddress/Program/Service/
		// InterfaceType intentionally unset: synthetic defaults to Any.
	}
	state, err := fw.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected read-back error after successful create")
	}
	if !strings.Contains(err.Error(), "was created in policy store") || !strings.Contains(err.Error(), "could not be read back") {
		t.Errorf("error must state the rule was created but could not be read back, got: %v", err)
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorPermission) {
		t.Errorf("read-back kind must be preserved on the wrapped error, got: %v", err)
	}
	if !errors.Is(err, ErrFirewallRulePermission) {
		t.Errorf("read-back cause must stay reachable via errors.Is, got: %v", err)
	}
	if state == nil {
		t.Fatal("expected synthetic non-nil state after successful create + failed read-back, got nil (orphan)")
	}
	if state.Name != "tfacc-633-rule" || state.PolicyStore != "PersistentStore" {
		t.Errorf("synthetic identity = name=%q policy_store=%q", state.Name, state.PolicyStore)
	}
	if state.DisplayName != "TFACC 633 Rule" || state.Description != "created, then read-back fails" {
		t.Errorf("synthetic display/description = %q/%q", state.DisplayName, state.Description)
	}
	if !state.Enabled || state.Direction != "Inbound" || state.Action != "Allow" {
		t.Errorf("synthetic enabled/direction/action = %v/%q/%q", state.Enabled, state.Direction, state.Action)
	}
	if state.Protocol != "TCP" {
		t.Errorf("synthetic Protocol = %q, want canonical TCP", state.Protocol)
	}
	if len(state.Profile) != 1 || state.Profile[0] != "Domain" {
		t.Errorf("synthetic Profile = %v", state.Profile)
	}
	if state.EdgeTraversalPolicy != "Block" {
		t.Errorf("synthetic EdgeTraversalPolicy = %q, want host default Block", state.EdgeTraversalPolicy)
	}
	if state.Group != "TfaccGroup" {
		t.Errorf("synthetic Group = %q", state.Group)
	}
	if len(state.LocalPort) != 1 || state.LocalPort[0] != "8443" {
		t.Errorf("synthetic LocalPort = %v", state.LocalPort)
	}
	for field, got := range map[string][]string{
		"RemotePort": state.RemotePort, "LocalAddress": state.LocalAddress, "RemoteAddress": state.RemoteAddress,
	} {
		if len(got) != 1 || got[0] != "Any" {
			t.Errorf("synthetic %s = %v, want [Any]", field, got)
		}
	}
	if state.Program != "Any" || state.Service != "Any" || state.InterfaceType != "Any" {
		t.Errorf("synthetic program/service/interface_type = %q/%q/%q, want Any/Any/Any", state.Program, state.Service, state.InterfaceType)
	}
}

func TestFirewallCreate_ReadBackNotFound_ReturnsSyntheticState(t *testing.T) {
	// C2 (winclient half): read-back returns (nil, nil) after a
	// successful create — Create must surface an explicit error with a
	// synthetic state, never (nil, nil).
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, nil)}, // create script succeeds
		{stdout: frOKNull()},   // read-back: rule reported absent
	})()

	input := FirewallRuleInput{
		Name:        "tfacc-633-rule",
		DisplayName: "TFACC 633 Rule",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	state, err := fw.Create(context.Background(), input)
	if err == nil {
		t.Fatal("read-back not-found after successful create must be an explicit error, got (state, nil)")
	}
	if !strings.Contains(err.Error(), "could not be read back") {
		t.Errorf("error must state the rule was created but could not be read back, got: %v", err)
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorNotFound) {
		t.Errorf("expected wrapped not_found kind, got: %v", err)
	}
	if !errors.Is(err, ErrFirewallRuleNotFound) {
		t.Errorf("not-found cause must stay reachable via errors.Is, got: %v", err)
	}
	if state == nil {
		t.Fatal("expected synthetic non-nil state, got nil")
	}
	if state.Name != "tfacc-633-rule" || state.PolicyStore != "PersistentStore" {
		t.Errorf("synthetic identity = name=%q policy_store=%q", state.Name, state.PolicyStore)
	}
	// Unset Enabled on Create projects the host default (true).
	if !state.Enabled {
		t.Error("synthetic Enabled must default to true when input leaves it unset")
	}
}

// TestFirewallCreate_ReadBackFailure_ExoticSyntheticProjection probes the
// synthetic projection (#633) with provider-reachable exotic inputs: empty
// non-nil lists vs nil lists, explicit non-default edge_traversal_policy,
// remote-address keywords/ranges/CIDR/host-route tokens, and the legacy "*"
// program sentinel. Every projected computed string must be a real value and
// every list a non-empty list of non-empty tokens, so firewallStateToModel
// can never persist an invalid model from the synthetic state.
func TestFirewallCreate_ReadBackFailure_ExoticSyntheticProjection(t *testing.T) {
	assertCompleteProjection := func(t *testing.T, state *FirewallRuleState) {
		t.Helper()
		for field, v := range map[string]string{
			"DisplayName": state.DisplayName, "Direction": state.Direction, "Action": state.Action,
			"Protocol": state.Protocol, "EdgeTraversalPolicy": state.EdgeTraversalPolicy,
			"Program": state.Program, "Service": state.Service, "InterfaceType": state.InterfaceType,
		} {
			if v == "" {
				t.Errorf("synthetic %s must never be empty (invalid model), got %q", field, v)
			}
		}
		for field, list := range map[string][]string{
			"Profile": state.Profile, "LocalPort": state.LocalPort, "RemotePort": state.RemotePort,
			"LocalAddress": state.LocalAddress, "RemoteAddress": state.RemoteAddress,
		} {
			if len(list) == 0 {
				t.Errorf("synthetic %s must default to [Any], got empty", field)
			}
			for _, el := range list {
				if strings.TrimSpace(el) == "" {
					t.Errorf("synthetic %s contains a blank element %q (invalid model)", field, el)
				}
			}
		}
	}

	t.Run("empty non-nil lists project like nil lists", func(t *testing.T) {
		fw := frNewClient(t)
		defer frStubSequence([]frResponse{
			{stdout: frOK(t, nil)}, // create script succeeds
			{err: errors.New("connection lost on read-back")},
		})()

		input := FirewallRuleInput{
			Name:          "tfacc-633-exotic",
			DisplayName:   "TFACC 633 Exotic",
			Direction:     "Inbound",
			Action:        "Allow",
			PolicyStore:   "PersistentStore",
			Profile:       []string{}, // empty non-nil, not nil
			LocalPort:     []string{},
			RemotePort:    []string{},
			LocalAddress:  []string{},
			RemoteAddress: []string{},
			// Protocol/EdgeTraversalPolicy/Program/Service/InterfaceType
			// left empty: synthetic must project the host defaults.
		}
		state, err := fw.Create(context.Background(), input)
		if err == nil {
			t.Fatal("expected read-back error after successful create")
		}
		if !strings.Contains(err.Error(), "was created in policy store") || !strings.Contains(err.Error(), "could not be read back") {
			t.Errorf("error must state the rule was created but could not be read back, got: %v", err)
		}
		if state == nil {
			t.Fatal("expected synthetic non-nil state, got nil (orphan)")
		}
		assertCompleteProjection(t, state)
		for field, got := range map[string][]string{
			"Profile": state.Profile, "LocalPort": state.LocalPort, "RemotePort": state.RemotePort,
			"LocalAddress": state.LocalAddress, "RemoteAddress": state.RemoteAddress,
		} {
			if len(got) != 1 || got[0] != "Any" {
				t.Errorf("empty-list synthetic %s = %v, want [Any] (same as nil)", field, got)
			}
		}
		if state.Protocol != "Any" || state.EdgeTraversalPolicy != "Block" {
			t.Errorf("synthetic protocol/edge_traversal_policy = %q/%q, want Any/Block", state.Protocol, state.EdgeTraversalPolicy)
		}
		if state.Program != "Any" || state.Service != "Any" || state.InterfaceType != "Any" {
			t.Errorf("synthetic program/service/interface_type = %q/%q/%q, want Any/Any/Any", state.Program, state.Service, state.InterfaceType)
		}
		if !state.Enabled {
			t.Error("synthetic Enabled must default to true when input leaves it unset")
		}
		if state.Group != "" || state.Description != "" {
			t.Errorf("synthetic group/description = %q/%q, want empty (observed no-group/no-description shapes)", state.Group, state.Description)
		}
	})

	t.Run("explicit edge traversal and exotic remote addresses", func(t *testing.T) {
		fw := frNewClient(t)
		defer frStubSequence([]frResponse{
			{stdout: frOK(t, nil)}, // create script succeeds
			{stdout: frErr(t, "unknown", "read-back exploded")},
		})()

		disabled := false
		input := FirewallRuleInput{
			Name:                "tfacc-633-exotic",
			DisplayName:         "TFACC 633 Exotic",
			Enabled:             &disabled,
			Direction:           "Inbound",
			Action:              "Allow",
			Profile:             []string{"Domain", "Private"},
			EdgeTraversalPolicy: "DeferToUser",
			PolicyStore:         "PersistentStore",
			Protocol:            "UDP",
			LocalPort:           []string{"5353-5353"},
			RemotePort:          []string{"53"},
			LocalAddress:        []string{"any"},
			RemoteAddress: []string{
				"192.0.2.1/32",               // host route folds to the bare IP
				"198.51.100.0/255.255.255.0", // dotted mask folds to CIDR
				"10.0.0.1/8",                 // CIDR masks to the network address
				"LocalSubnet6",               // IPv6-restricted keyword
				"2001:db8::1-2001:db8::5",    // IPv6 range
			},
			Program:       `C:\Program Files (x86)\app.exe`,
			Service:       "MSSQL$INSTANCE",
			InterfaceType: "Wireless",
		}
		state, err := fw.Create(context.Background(), input)
		if err == nil {
			t.Fatal("expected read-back error after successful create")
		}
		if state == nil {
			t.Fatal("expected synthetic non-nil state, got nil (orphan)")
		}
		assertCompleteProjection(t, state)
		if state.Enabled {
			t.Error("synthetic Enabled must keep the explicit false from input")
		}
		if state.EdgeTraversalPolicy != "DeferToUser" {
			t.Errorf("synthetic EdgeTraversalPolicy = %q, want the explicit DeferToUser preserved", state.EdgeTraversalPolicy)
		}
		if len(state.Profile) != 2 || state.Profile[0] != "Domain" || state.Profile[1] != "Private" {
			t.Errorf("synthetic Profile = %v, want [Domain Private]", state.Profile)
		}
		// The synthetic profile must be a copy: mutating the returned state
		// must not rewrite the caller's input slice.
		state.Profile[0] = "MUTATED"
		if input.Profile[0] != "Domain" {
			t.Errorf("synthetic Profile aliases the input slice: input.Profile[0] = %q", input.Profile[0])
		}
		if state.Protocol != "UDP" {
			t.Errorf("synthetic Protocol = %q, want UDP", state.Protocol)
		}
		if len(state.LocalPort) != 1 || state.LocalPort[0] != "5353" {
			t.Errorf("synthetic LocalPort = %v, want [5353] (degenerate range collapsed)", state.LocalPort)
		}
		if len(state.RemotePort) != 1 || state.RemotePort[0] != "53" {
			t.Errorf("synthetic RemotePort = %v, want [53]", state.RemotePort)
		}
		if len(state.LocalAddress) != 1 || state.LocalAddress[0] != "Any" {
			t.Errorf("synthetic LocalAddress = %v, want [Any]", state.LocalAddress)
		}
		wantRemote := []string{"10.0.0.0/8", "192.0.2.1", "198.51.100.0/24", "2001:db8::1-2001:db8::5", "LocalSubnet6"}
		if strings.Join(state.RemoteAddress, "|") != strings.Join(wantRemote, "|") {
			t.Errorf("synthetic RemoteAddress = %v, want %v", state.RemoteAddress, wantRemote)
		}
		if state.Program != `C:\Program Files (x86)\app.exe` || state.Service != "MSSQL$INSTANCE" || state.InterfaceType != "Wireless" {
			t.Errorf("synthetic program/service/interface_type = %q/%q/%q, want verbatim input values",
				state.Program, state.Service, state.InterfaceType)
		}
	})
}

func TestFirewallCreate_PreMutationFailures_ReturnNilState(t *testing.T) {
	// C3: failures before the create script succeeds persist nothing —
	// (nil, err) even though the provider would persist a non-nil state.
	base := FirewallRuleInput{
		Name:        "tfacc-633-rule",
		DisplayName: "TFACC 633 Rule",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}

	t.Run("already_exists", func(t *testing.T) {
		fw := frNewClient(t)
		defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return frErr(t, "already_exists", "rule already exists"), "", nil
		})()
		state, err := fw.Create(context.Background(), base)
		if err == nil {
			t.Fatal("expected already_exists error")
		}
		if state != nil {
			t.Errorf("already_exists must return nil state, got %+v", state)
		}
	})

	t.Run("validation wildcard name", func(t *testing.T) {
		fw := frNewClient(t)
		runs := 0
		defer frStubCountingRun([]frResponse{{stdout: frOKNull()}}, &runs)()
		input := base
		input.Name = "ZZZ*"
		state, err := fw.Create(context.Background(), input)
		if err == nil {
			t.Fatal("expected invalid_input error")
		}
		if state != nil {
			t.Errorf("validation failure must return nil state, got %+v", state)
		}
		if runs != 0 {
			t.Errorf("validation must precede any script dispatch, ran %d scripts", runs)
		}
	})

	t.Run("validation program newline", func(t *testing.T) {
		fw := frNewClient(t)
		runs := 0
		defer frStubCountingRun([]frResponse{{stdout: frOKNull()}}, &runs)()
		input := base
		input.Program = "C:\\bad\napp.exe"
		state, err := fw.Create(context.Background(), input)
		if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Fatalf("expected invalid_input for a program with a line break, got %v", err)
		}
		if state != nil {
			t.Errorf("validation failure must return nil state, got %+v", state)
		}
		if runs != 0 {
			t.Errorf("validation must precede any script dispatch, ran %d scripts", runs)
		}
	})

	t.Run("read-only store", func(t *testing.T) {
		fw := frNewClient(t)
		input := base
		input.PolicyStore = "GroupPolicy"
		state, err := fw.Create(context.Background(), input)
		if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
			t.Fatalf("expected read_only_store, got %v", err)
		}
		if state != nil {
			t.Errorf("read-only store must return nil state, got %+v", state)
		}
	})

	t.Run("management-path guard", func(t *testing.T) {
		fw := frNewClient(t)
		runs := 0
		defer frStubCountingRun([]frResponse{{stdout: frOKNull()}}, &runs)()
		defer frStubManagementPath(testManagementPath(), nil, nil)()
		enabled := true
		input := base
		input.Action = "Block"
		input.Protocol = "TCP"
		input.Enabled = &enabled
		input.LocalPort = []string{"22"} // probed SSH port: lockout shape
		state, err := fw.Create(context.Background(), input)
		if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
			t.Fatalf("expected management_path_at_risk, got %v", err)
		}
		if state != nil {
			t.Errorf("guard refusal must return nil state, got %+v", state)
		}
		if runs != 0 {
			t.Errorf("guard refusal must precede any script dispatch, ran %d scripts", runs)
		}
	})

	t.Run("create script transport error", func(t *testing.T) {
		fw := frNewClient(t)
		defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "", errors.New("connection lost")
		})()
		state, err := fw.Create(context.Background(), base)
		if err == nil {
			t.Fatal("expected transport error")
		}
		if state != nil {
			t.Errorf("create-script failure must return nil state, got %+v", state)
		}
	})
}

func TestFirewallUpdate_ReadBackFailure_ReturnsSyntheticState(t *testing.T) {
	// #633 consistency: same contract on Update. The guard is skipped
	// (UnsafeSkipManagementCheck), so the stub sequence is exactly
	// update script + failing read-back.
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, nil)}, // update script succeeds
		{stdout: frErr(t, "permission_denied", "access denied on read-back")},
	})()

	input := FirewallRuleInput{
		Name:                      "tfacc-633-rule",
		DisplayName:               "TFACC 633 Updated",
		Description:               "updated, then read-back fails",
		Direction:                 "Inbound",
		Action:                    "Allow",
		PolicyStore:               "PersistentStore",
		Protocol:                  "UDP",
		LocalPort:                 []string{"5353"},
		UnsafeSkipManagementCheck: true,
	}
	state, err := fw.Update(context.Background(), "tfacc-633-rule", "PersistentStore", input)
	if err == nil {
		t.Fatal("expected read-back error after successful update")
	}
	if !strings.Contains(err.Error(), "was updated in policy store") || !strings.Contains(err.Error(), "could not be read back") {
		t.Errorf("error must state the rule was updated but could not be read back, got: %v", err)
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorPermission) {
		t.Errorf("read-back kind must be preserved, got: %v", err)
	}
	if state == nil {
		t.Fatal("expected synthetic non-nil state after successful update + failed read-back, got nil")
	}
	if state.Name != "tfacc-633-rule" || state.PolicyStore != "PersistentStore" {
		t.Errorf("synthetic identity = name=%q policy_store=%q", state.Name, state.PolicyStore)
	}
	if state.DisplayName != "TFACC 633 Updated" || state.Protocol != "UDP" {
		t.Errorf("synthetic display_name/protocol = %q/%q", state.DisplayName, state.Protocol)
	}
	if len(state.LocalPort) != 1 || state.LocalPort[0] != "5353" {
		t.Errorf("synthetic LocalPort = %v", state.LocalPort)
	}
	if len(state.RemotePort) != 1 || state.RemotePort[0] != "Any" {
		t.Errorf("synthetic RemotePort = %v, want [Any]", state.RemotePort)
	}
}

func TestFirewallUpdate_ReadBackNotFound_ReturnsSyntheticState(t *testing.T) {
	// Update read-back (nil, nil) must also be an explicit error with a
	// synthetic state, never a (nil, nil) success.
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, nil)}, // update script succeeds
		{stdout: frOKNull()},   // read-back: rule reported absent
	})()

	input := FirewallRuleInput{
		Name:                      "tfacc-633-rule",
		DisplayName:               "TFACC 633 Updated",
		Direction:                 "Inbound",
		Action:                    "Allow",
		PolicyStore:               "PersistentStore",
		UnsafeSkipManagementCheck: true,
	}
	state, err := fw.Update(context.Background(), "tfacc-633-rule", "PersistentStore", input)
	if err == nil {
		t.Fatal("read-back not-found after successful update must be an explicit error, got (state, nil)")
	}
	if !strings.Contains(err.Error(), "was updated") || !strings.Contains(err.Error(), "could not be read back") {
		t.Errorf("unexpected error: %v", err)
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorNotFound) {
		t.Errorf("expected wrapped not_found kind, got: %v", err)
	}
	if state == nil {
		t.Fatal("expected synthetic non-nil state, got nil")
	}
	if state.Name != "tfacc-633-rule" || state.DisplayName != "TFACC 633 Updated" {
		t.Errorf("synthetic name/display_name = %q/%q", state.Name, state.DisplayName)
	}
}

func TestFirewallUpdate_PreMutationFailures_ReturnNilState(t *testing.T) {
	// C3 on Update: failures before the update script succeeds persist
	// nothing — (nil, err) with no mutation dispatched.
	t.Run("read-only store", func(t *testing.T) {
		fw := frNewClient(t)
		input := FirewallRuleInput{
			Name:        "tfacc-633-rule",
			DisplayName: "TFACC 633 Rule",
			Direction:   "Inbound",
			Action:      "Allow",
			PolicyStore: "RSOP",
		}
		state, err := fw.Update(context.Background(), "tfacc-633-rule", "RSOP", input)
		if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
			t.Fatalf("expected read_only_store, got %v", err)
		}
		if state != nil {
			t.Errorf("pre-mutation update failure must return nil state, got %+v", state)
		}
	})

	t.Run("management-path guard", func(t *testing.T) {
		// Mirrors the Create management-guard subtest in
		// TestFirewallCreate_PreMutationFailures_ReturnNilState: a
		// covering inbound Block update is refused by the guard
		// before any script is dispatched (Block-shape classification
		// probes once and refuses without a prior read).
		fw := frNewClient(t)
		runs := 0
		defer frStubCountingRun([]frResponse{{stdout: frOKNull()}}, &runs)()
		defer frStubManagementPath(testManagementPath(), nil, nil)()
		enabled := true
		input := FirewallRuleInput{
			Name:        "tfacc-633-rule",
			DisplayName: "TFACC 633 Rule",
			Direction:   "Inbound",
			Action:      "Block",
			PolicyStore: "PersistentStore",
			Protocol:    "TCP",
			Enabled:     &enabled,
			LocalPort:   []string{"22"}, // probed SSH port: lockout shape
		}
		state, err := fw.Update(context.Background(), "tfacc-633-rule", "PersistentStore", input)
		if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
			t.Fatalf("expected management_path_at_risk, got %v", err)
		}
		if state != nil {
			t.Errorf("guard refusal must return nil state, got %+v", state)
		}
		if runs != 0 {
			t.Errorf("guard refusal must precede any script dispatch, ran %d scripts", runs)
		}
	})
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestFirewallRead_HappyPath(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frOK(t, testFRStateData), "", nil
	})()

	state, err := fw.Read(context.Background(), "TEST-RULE-01", "PersistentStore")
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if state.Name != "TEST-RULE-01" {
		t.Errorf("Name = %q", state.Name)
	}
	if !state.Enabled {
		t.Error("Enabled should be true")
	}
	if state.Protocol != "TCP" {
		t.Errorf("Protocol = %q", state.Protocol)
	}
}

func TestFirewallRead_NotFound_NullData(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frOKNull(), "", nil
	})()

	state, err := fw.Read(context.Background(), "GONE-RULE", "PersistentStore")
	if err != nil {
		t.Fatalf("Read error (should be nil for not-found): %v", err)
	}
	if state != nil {
		t.Errorf("expected nil state for not-found rule, got %+v", state)
	}
}

func TestFirewallRead_PermissionDenied(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frErr(t, "permission_denied", "access denied"), "", nil
	})()

	_, err := fw.Read(context.Background(), "RULE", "PersistentStore")
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

func TestFirewallRead_TransportError(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("network timeout")
	})()

	_, err := fw.Read(context.Background(), "RULE", "PersistentStore")
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestFirewallRead_MalformedStateJSON(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":{invalid}}` + "\n", "", nil
	})()

	_, err := fw.Read(context.Background(), "RULE", "PersistentStore")
	if err == nil {
		t.Fatal("expected error for malformed state JSON")
	}
}

func TestFirewallRead_WildcardName_NotGuarded(t *testing.T) {
	// #543: winclient Read is deliberately not guarded by
	// ValidateFirewallRuleName so the resource Read path can refresh a
	// legacy rule whose literal name contains wildcard characters. The
	// mutating paths refuse such names, and the data source handler
	// validates before calling Read.
	fw := frNewClient(t)
	called := false
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return frOK(t, testFRStateData), "", nil
	})()

	state, err := fw.Read(context.Background(), "ZZZ*", "PersistentStore")
	if err != nil {
		t.Fatalf("Read error (wildcard names must not be guarded on Read): %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if !called {
		t.Error("runPowerShell should be called for Read")
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestFirewallUpdate_HappyPath(t *testing.T) {
	fw := frNewClient(t)

	updatedState := map[string]any{
		"name":                  "TEST-RULE-01",
		"display_name":          "Updated Display Name",
		"description":           "Updated",
		"enabled":               false,
		"direction":             "Inbound",
		"action":                "Block",
		"profile":               []string{"Private"},
		"edge_traversal_policy": "Block",
		"group":                 "TestGroup",
		"policy_store":          "PersistentStore",
		"protocol":              "UDP",
		"local_port":            []string{"53"},
		"remote_port":           []string{"Any"},
		"local_address":         []string{"Any"},
		"remote_address":        []string{"Any"},
		"program":               "Any",
		"service":               "Any",
		"interface_type":        "Any",
	}

	// #544: the input must not be a lockout shape (the previous
	// Block/Any-protocol/all-ports input is exactly what the guard now
	// refuses), so this exercises a Block rule on UDP/53 — non-risky, but
	// still not a covering Allow, so the guard reads the prior rule first
	// (absent here) and never probes.
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()
	defer frStubSequence([]frResponse{
		{stdout: frOKNull()},            // guard prior read: absent
		{stdout: frOK(t, nil)},          // update script: Emit-OK $null
		{stdout: frOK(t, updatedState)}, // read script: Emit-OK $state
	})()

	input := FirewallRuleInput{
		Name:        "TEST-RULE-01",
		DisplayName: "Updated Display Name",
		Direction:   "Inbound",
		Action:      "Block",
		Protocol:    "UDP",
		LocalPort:   []string{"53"},
		PolicyStore: "PersistentStore",
	}
	state, err := fw.Update(context.Background(), "TEST-RULE-01", "PersistentStore", input)
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if state.DisplayName != "Updated Display Name" {
		t.Errorf("DisplayName = %q", state.DisplayName)
	}
	if mgmtCalls != 0 {
		t.Errorf("non-risky update must not probe the management path, got %d probes", mgmtCalls)
	}
}

func TestFirewallUpdate_NotFound(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frErr(t, "not_found", "rule not found"), "", nil
	})()

	input := FirewallRuleInput{
		Name:        "GONE",
		DisplayName: "Gone",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "PersistentStore",
	}
	_, err := fw.Update(context.Background(), "GONE", "PersistentStore", input)
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorNotFound) {
		t.Errorf("expected not_found, got %v", err)
	}
}

func TestFirewallUpdate_ReadOnlyStore(t *testing.T) {
	fw := frNewClient(t)
	called := false
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()

	input := FirewallRuleInput{
		Name:        "R",
		DisplayName: "R",
		Direction:   "Inbound",
		Action:      "Allow",
		PolicyStore: "RSOP",
	}
	_, err := fw.Update(context.Background(), "R", "RSOP", input)
	if err == nil {
		t.Fatal("expected error for read-only store")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
		t.Errorf("expected read_only_store, got %v", err)
	}
	if called {
		t.Error("runPowerShell should not be called for read-only store")
	}
}

func TestFirewallUpdate_WildcardName_RejectedBeforeDispatch(t *testing.T) {
	// #543 rev.1: Update guards both name carriers independently — a
	// wildcard in either the name argument (the dispatched -Name) or in
	// input.Name must be refused before any script is dispatched.
	for _, tc := range []struct {
		name      string // Update name argument
		inputName string // FirewallRuleInput.Name
	}{
		{name: "ZZZ*", inputName: "VALID-RULE"},
		{name: "VALID-RULE", inputName: "ZZZ*"},
	} {
		t.Run("name="+tc.name+"/input.Name="+tc.inputName, func(t *testing.T) {
			fw := frNewClient(t)
			called := false
			defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				called = true
				return "", "", nil
			})()

			input := FirewallRuleInput{
				Name:        tc.inputName,
				DisplayName: "R",
				Direction:   "Inbound",
				Action:      "Allow",
				PolicyStore: "PersistentStore",
			}
			_, err := fw.Update(context.Background(), tc.name, "PersistentStore", input)
			if err == nil {
				t.Fatal("expected error for wildcard name")
			}
			if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
				t.Errorf("expected invalid_input, got %v", err)
			}
			if called {
				t.Error("runPowerShell should not be called for wildcard name")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestFirewallDelete_HappyPath(t *testing.T) {
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frOK(t, nil), "", nil
	})()

	err := fw.Delete(context.Background(), "TEST-RULE-01", "PersistentStore", false)
	if err != nil {
		t.Fatalf("Delete error: %v", err)
	}
}

func TestFirewallDelete_Idempotent_NotFound(t *testing.T) {
	// The PS script handles not_found inside frDeleteBody by emitting Emit-OK $null.
	fw := frNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return frOK(t, nil), "", nil
	})()

	err := fw.Delete(context.Background(), "ALREADY-GONE", "PersistentStore", false)
	if err != nil {
		t.Fatalf("Delete idempotent error: %v", err)
	}
}

func TestFirewallDelete_ReadOnlyStore(t *testing.T) {
	fw := frNewClient(t)
	called := false
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()

	err := fw.Delete(context.Background(), "R", "GroupPolicy", false)
	if err == nil {
		t.Fatal("expected error for read-only store")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorReadOnlyStore) {
		t.Errorf("expected read_only_store, got %v", err)
	}
	if called {
		t.Error("runPowerShell should not be called for read-only store")
	}
}

func TestFirewallDelete_WildcardName_RejectedBeforeDispatch(t *testing.T) {
	fw := frNewClient(t)
	called := false
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()

	err := fw.Delete(context.Background(), "ZZZ*", "PersistentStore", false)
	if err == nil {
		t.Fatal("expected error for wildcard name")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
		t.Errorf("expected invalid_input, got %v", err)
	}
	if called {
		t.Error("runPowerShell should not be called for wildcard name")
	}
}

func TestFirewallDelete_TransportError(t *testing.T) {
	fw := frNewClient(t)
	// #544: Delete first reads the prior rule for the management-path
	// guard (absent here, so it proceeds unprobed); the transport error
	// then surfaces from the delete script itself.
	defer frStubSequence([]frResponse{
		{stdout: frOKNull()},
		{err: errors.New("connection reset")},
	})()

	err := fw.Delete(context.Background(), "R", "PersistentStore", false)
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsFirewallRuleError(err, FirewallRuleErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestFirewallDelete_PermissionDenied(t *testing.T) {
	fw := frNewClient(t)
	// #544: the guard's prior read sees an absent rule and proceeds; the
	// permission error then surfaces from the delete script itself.
	defer frStubSequence([]frResponse{
		{stdout: frOKNull()},
		{stdout: frErr(t, "permission_denied", "access denied")},
	})()

	err := fw.Delete(context.Background(), "R", "PersistentStore", false)
	if !IsFirewallRuleError(err, FirewallRuleErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// buildFirewallReplacer
// ---------------------------------------------------------------------------

func TestBuildFirewallReplacer(t *testing.T) {
	r := buildFirewallReplacer("MY-RULE", "PersistentStore")
	script := "Name=@@NAME@@ PolicyStore=@@PSTORE@@"
	got := r.Replace(script)
	if !strings.Contains(got, "'MY-RULE'") {
		t.Errorf("@@NAME@@ not replaced: %s", got)
	}
	if !strings.Contains(got, "'PersistentStore'") {
		t.Errorf("@@PSTORE@@ not replaced: %s", got)
	}
}

// ---------------------------------------------------------------------------
// Canonicalisation (F01/F02/F03): plan spellings fold to what Windows reports
// ---------------------------------------------------------------------------

func TestCanonicalFirewallProtocol(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"TCP", "TCP"},
		{"tcp", "TCP"},
		{"Tcp", "TCP"},
		{"UDP", "UDP"},
		{"udp", "UDP"},
		{"ICMPv4", "ICMPv4"},
		{"icmpv4", "ICMPv4"},
		{"ICMPv6", "ICMPv6"},
		{"icmpv6", "ICMPv6"},
		{"IGMP", "2"},
		{"igmp", "2"},
		{"2", "2"},
		{"Any", "Any"},
		{"ANY", "Any"},
		{"any", "Any"},
		{"1", "ICMPv4"},
		{"6", "TCP"},
		{"17", "UDP"},
		{"58", "ICMPv6"},
		{"47", "47"},
		{"0", "0"},
		{"255", "255"},
		{"", ""},
		{"  TCP  ", "TCP"},
	} {
		t.Run(tt.in, func(t *testing.T) {
			if got := CanonicalFirewallProtocol(tt.in); got != tt.want {
				t.Errorf("CanonicalFirewallProtocol(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestCanonicalFirewallPort(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"80", "80"},
		{"55014-55014", "55014"},
		{"80-80", "80"},
		{"8000-8100", "8000-8100"},
		{"Any", "Any"},
		{"any", "Any"},
		{"ANY", "Any"},
		{"  443  ", "443"},
		{"", ""},
	} {
		t.Run(tt.in, func(t *testing.T) {
			if got := CanonicalFirewallPort(tt.in); got != tt.want {
				t.Errorf("CanonicalFirewallPort(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestCanonicalFirewallAddress(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"Any", "Any"},
		{"any", "Any"},
		{"ANY", "Any"},
		{"192.168.1.1", "192.168.1.1"},
		{"192.0.2.1/32", "192.0.2.1"},
		{"2001:db8:1::5/128", "2001:db8:1::5"},
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"2001:db8::/64", "2001:db8::/64"},
		{"  LocalSubnet  ", "LocalSubnet"},
		// #559: keywords fold to the host spelling so imported system
		// rules compare equal to any-casing configuration.
		{"localsubnet", "LocalSubnet"},
		{"LOCALSUBNET", "LocalSubnet"},
		{"dns", "DNS"},
		{"DhCp", "DHCP"},
		{"wins", "WINS"},
		{"defaultgateway", "DefaultGateway"},
		{"internet", "Internet"},
		{"INTRANET", "Intranet"},
		{"intranetremoteaccess", "IntranetRemoteAccess"},
		{"playtodevice", "PlayToDevice"},
		{"captiveportal", "CaptivePortal"},
		{"localsubnet4", "LocalSubnet4"},
		{"LOCALSUBNET6", "LocalSubnet6"},
		{"dns4", "DNS4"},
		{"192.168.1.10-192.168.1.20", "192.168.1.10-192.168.1.20"},
		{"192.168.1.10 - 192.168.1.20", "192.168.1.10-192.168.1.20"},
		// #655: bare IPs re-emit via net/netip (compressed, lowercase).
		{"2001:0DB8::1", "2001:db8::1"},
		{"2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"192.0.2.1", "192.0.2.1"},
		// #655: CIDRs mask to the network address (host-verified).
		{"10.0.0.1/8", "10.0.0.0/8"},
		{"2001:0DB8:0000::0001/32", "2001:db8::/32"},
		{"::ffff:c000:201/120", "::ffff:192.0.2.0/120"},
		// #655: IPv4-mapped IPv6 keeps its dotted form (host-verified;
		// net.IP.String would collapse it, netip preserves it).
		{"::ffff:192.0.2.1", "::ffff:192.0.2.1"},
		{"::ffff:c000:201", "::ffff:192.0.2.1"},
		{"::ffff:c000:201/128", "::ffff:192.0.2.1"},
		// #655: range endpoints canonicalise individually; a
		// degenerate lo==hi range is preserved, not collapsed.
		{"::ffff:c000:201-::ffff:c000:210", "::ffff:192.0.2.1-::ffff:192.0.2.16"},
		{"10.0.0.1-10.0.0.1", "10.0.0.1-10.0.0.1"},
		{"2001:0DB8::1-2001:0DB8::9", "2001:db8::1-2001:db8::9"},
		// #655: zone-bearing and unparseable tokens pass verbatim.
		{"fe80::1%eth0", "fe80::1%eth0"},
		{"FE80::1%ETH0", "FE80::1%ETH0"},
		{"fe80::1%eth0-fe80::2%eth0", "fe80::1%eth0-fe80::2%eth0"},
		{"999.999.999.999", "999.999.999.999"},
		{"garbage", "garbage"},
	} {
		t.Run(tt.in, func(t *testing.T) {
			if got := CanonicalFirewallAddress(tt.in); got != tt.want {
				t.Errorf("CanonicalFirewallAddress(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// #559: token grammar shared by the provider plan validators.
func TestValidateFirewallAddressToken(t *testing.T) {
	for _, ok := range []string{
		"Any", "LocalSubnet", "localsubnet", "DNS", "DHCP", "WINS", "DefaultGateway",
		"Internet", "Intranet", "IntranetRemoteAccess", "PlayToDevice", "CaptivePortal",
		"LocalSubnet4", "LocalSubnet6", "DNS4",
		"192.168.1.1", "2001:db8::1", "192.168.0.0/16",
		"192.168.1.10-192.168.1.20", "2001:db8::1-2001:db8::9",
	} {
		if err := ValidateFirewallAddressToken(ok); err != nil {
			t.Errorf("ValidateFirewallAddressToken(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"", " ", "garbage", "FooSubnet", "999.999.999.999",
		"Remoteinternet", "RemoteInternet", // host-verified non-keywords (#559 review)
		"Any4", "Any6", // suffix restriction does not apply to Any (host-verified, #559 review)
		"localsubnet5", "LocalSubnet44",
		"192.168.1.20-192.168.1.10",      // reversed v4
		"2001:db8::9-2001:db8::1",        // reversed v6
		"192.168.1.1-2001:db8::1",        // mixed families
		"192.168.1.1-::ffff:192.168.1.2", // IPv4-mapped v6 literal: mixed by form
		"192.168.1.1-", "-192.168.1.1", "10.0.0.1; rm",
		"10.0.0.1 - 10.0.0.2", // interior whitespace: host grammar has none
	} {
		err := ValidateFirewallAddressToken(bad)
		if err == nil {
			t.Errorf("ValidateFirewallAddressToken(%q) = nil, want invalid_input", bad)
		} else if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("ValidateFirewallAddressToken(%q) wrong kind: %v", bad, err)
		}
	}
}

// #655: program/service/group validators are structural only — CR/LF/NUL
// are rejected, program additionally rejects '*'/'?' except the exact
// value "*". Everything psQuote can carry verbatim (parentheses, %, $,
// quotes, backticks, semicolons) is accepted so host values round-trip.
func TestValidateFirewallProgram(t *testing.T) {
	for _, ok := range []string{
		"", "Any", "*",
		`C:\Program Files (x86)\App\app.exe`,
		`%SystemRoot%\System32\app.exe`,
		`C:\O'Brien\app.exe`, `C:\a&b\app.exe`, `C:\MSSQL$INSTANCE\app.exe`,
		`C:\a;b\app.exe`, "$(whoami)", "`id`", `"quoted"`, "'quoted'",
		`  C:\spaced\app.exe  `,
	} {
		if err := ValidateFirewallProgram(ok); err != nil {
			t.Errorf("ValidateFirewallProgram(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"C:\\Probe*\\app.exe", "C:\\Probe?\\app.exe", "**", "a*", "a?", "?", "C:\\*\\app.exe", " *",
		"a\nb", "a\rb", "a\x00b", "\n",
	} {
		err := ValidateFirewallProgram(bad)
		if err == nil {
			t.Errorf("ValidateFirewallProgram(%q) = nil, want invalid_input", bad)
		} else if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("ValidateFirewallProgram(%q) wrong kind: %v", bad, err)
		} else if !errors.Is(err, ErrFirewallRuleInvalidInput) {
			t.Errorf("ValidateFirewallProgram(%q) must match ErrFirewallRuleInvalidInput: %v", bad, err)
		}
	}
}

func TestValidateFirewallService(t *testing.T) {
	for _, ok := range []string{
		"", "Any", "*", "MSSQL$INSTANCE", "O'Brien svc", "a&b",
		"$(whoami)", "`id`", `"quoted"`, "'quoted'", "a;b", "a|b", "svc>name",
		`%SystemRoot%\svc`,
	} {
		if err := ValidateFirewallService(ok); err != nil {
			t.Errorf("ValidateFirewallService(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b", "svc\n", "\r"} {
		err := ValidateFirewallService(bad)
		if err == nil {
			t.Errorf("ValidateFirewallService(%q) = nil, want invalid_input", bad)
		} else if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("ValidateFirewallService(%q) wrong kind: %v", bad, err)
		}
	}
}

func TestValidateFirewallGroup(t *testing.T) {
	for _, ok := range []string{
		"", "Any", "*",
		`@%SystemRoot%\system32\firewallapi.dll,-37302`,
		"@FirewallAPI.dll,-32752",
		"(parenthesised group)", "My Rule Group-1.2", "a&b;$(x)`y`",
	} {
		if err := ValidateFirewallGroup(ok); err != nil {
			t.Errorf("ValidateFirewallGroup(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b", "group\r\nx"} {
		err := ValidateFirewallGroup(bad)
		if err == nil {
			t.Errorf("ValidateFirewallGroup(%q) = nil, want invalid_input", bad)
		} else if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("ValidateFirewallGroup(%q) wrong kind: %v", bad, err)
		}
	}
}

// #655: Create mirrors the structural validators before any probe or
// script dispatch, returning the typed invalid_input error.
func TestFirewallCreate_RejectsInvalidProgramServiceGroup(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		runs++
		return frOKNull(), "", nil
	})()

	base := FirewallRuleInput{
		Name: "RULE-MIN", DisplayName: "R", Direction: "Inbound", Action: "Allow",
		PolicyStore: "PersistentStore",
	}
	for _, tc := range []struct {
		name   string
		mutate func(*FirewallRuleInput)
	}{
		{"program wildcard", func(in *FirewallRuleInput) { in.Program = `C:\Probe*\app.exe` }},
		{"program newline", func(in *FirewallRuleInput) { in.Program = "a\nb" }},
		{"service NUL", func(in *FirewallRuleInput) { in.Service = "a\x00b" }},
		{"group CR", func(in *FirewallRuleInput) { in.Group = "a\rb" }},
	} {
		input := base
		tc.mutate(&input)
		_, err := fw.Create(context.Background(), input)
		if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("Create %s: got %v, want invalid_input", tc.name, err)
		}
	}
	if runs != 0 {
		t.Errorf("invalid Create inputs must be refused before dispatch, ran %d scripts", runs)
	}
}

// #655: Update mirrors the program/service structural validators before
// any probe or script dispatch.
func TestFirewallUpdate_RejectsInvalidProgramService(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		runs++
		return frOKNull(), "", nil
	})()

	base := FirewallRuleInput{
		Name: "RULE-MIN", DisplayName: "R", Direction: "Inbound", Action: "Allow",
		PolicyStore: "PersistentStore",
	}
	for _, tc := range []struct {
		name   string
		mutate func(*FirewallRuleInput)
	}{
		{"program ?", func(in *FirewallRuleInput) { in.Program = `C:\Probe?\app.exe` }},
		{"service newline", func(in *FirewallRuleInput) { in.Service = "a\nb" }},
	} {
		input := base
		input.Name = "RULE-MIN"
		tc.mutate(&input)
		_, err := fw.Update(context.Background(), "RULE-MIN", "PersistentStore", input)
		if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("Update %s: got %v, want invalid_input", tc.name, err)
		}
	}
	if runs != 0 {
		t.Errorf("invalid Update inputs must be refused before dispatch, ran %d scripts", runs)
	}
}

func TestValidateFirewallPortToken(t *testing.T) {
	for _, ok := range []string{
		"Any", "RPC", "rpc", "RPCEPMap", "rpc-epmap", "Teredo", "IPHTTPSIn", "IPHTTPSOut", "PlayToDiscovery",
		"0", "80", "65535", "8000-8100", "80-80", "080",
	} {
		if err := ValidateFirewallPortToken(ok); err != nil {
			t.Errorf("ValidateFirewallPortToken(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"", "http", "RPC2", "65536", "-1", "8100-8000", "80-90-100", "80;", "8 0",
		"IPHTTPS",                            // host keyword forms are IPHTTPSIn/IPHTTPSOut only
		"+80", "+80-90", "80 - 90", "80- 90", // sign/interior space: canonicaliser-proof shapes
	} {
		err := ValidateFirewallPortToken(bad)
		if err == nil {
			t.Errorf("ValidateFirewallPortToken(%q) = nil, want invalid_input", bad)
		} else if !IsFirewallRuleError(err, FirewallRuleErrorInvalidInput) {
			t.Errorf("ValidateFirewallPortToken(%q) wrong kind: %v", bad, err)
		}
	}
	// Keywords canonicalise to the host spelling (the hyphenated
	// RPC-EPMap alias contains a hyphen and must not be treated as a
	// range; host spelling is RPCEPMap).
	if got := CanonicalFirewallPort("rpc-epmap"); got != "RPCEPMap" {
		t.Errorf("CanonicalFirewallPort(rpc-epmap) = %q, want RPCEPMap", got)
	}
	if got := CanonicalFirewallPort("rpcepmap"); got != "RPCEPMap" {
		t.Errorf("CanonicalFirewallPort(rpcepmap) = %q, want RPCEPMap", got)
	}
	if got := CanonicalFirewallPort("playtodiscovery"); got != "PlayToDiscovery" {
		t.Errorf("CanonicalFirewallPort(playtodiscovery) = %q, want PlayToDiscovery", got)
	}
	// Numeric canonicalisation strips leading zeros (validator-accepted
	// shapes must canonicalise to the host spelling).
	for in, want := range map[string]string{"080": "80", "080-80": "80", "080-090": "80-90", "0-0": "0"} {
		if got := CanonicalFirewallPort(in); got != want {
			t.Errorf("CanonicalFirewallPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalFirewallPortList_SortsDedupesCollapses(t *testing.T) {
	got := CanonicalFirewallPortList([]string{"80", "443", "80", "55014-55014", "any"})
	want := []string{"443", "55014", "80", "Any"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestCanonicalFirewallPortList_NilStaysNil(t *testing.T) {
	if got := CanonicalFirewallPortList(nil); got != nil {
		t.Errorf("nil → %v, want nil", got)
	}
	if got := CanonicalFirewallAddressList(nil); got != nil {
		t.Errorf("nil → %v, want nil", got)
	}
}

func TestCanonicalFirewallAddressList_SortsAndFoldsAny(t *testing.T) {
	got := CanonicalFirewallAddressList([]string{"10.0.0.0/8", "any", "192.168.1.1"})
	want := []string{"10.0.0.0/8", "192.168.1.1", "Any"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// #655: duplicates collapse by canonical value, not by spelling.
func TestCanonicalFirewallAddressList_CollapsesCanonicalDuplicates(t *testing.T) {
	got := CanonicalFirewallAddressList([]string{"2001:0DB8::1", "2001:db8::1", "10.0.0.1/8", "10.0.0.0/8"})
	want := []string{"10.0.0.0/8", "2001:db8::1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestParseFirewallRuleState_CanonicalisesWindowsSpellings(t *testing.T) {
	data := testFRStateData
	dataCopy := make(map[string]any, len(data))
	for key, value := range data {
		dataCopy[key] = value
	}
	// Spellings Windows may report that differ from user config (F01/F02/F03).
	dataCopy["protocol"] = "tcp"
	dataCopy["local_port"] = []string{"80", "55014-55014", "443"}
	dataCopy["remote_address"] = []string{"10.0.0.0/8", "any"}
	raw, err := json.Marshal(dataCopy)
	if err != nil {
		t.Fatalf("marshal firewall state: %v", err)
	}
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	state, err := parseFirewallRuleState(resp, "PersistentStore")
	if err != nil {
		t.Fatalf("parseFirewallRuleState: %v", err)
	}
	if state.Protocol != "TCP" {
		t.Errorf("Protocol = %q, want TCP", state.Protocol)
	}
	wantPorts := []string{"443", "55014", "80"}
	if len(state.LocalPort) != len(wantPorts) {
		t.Fatalf("LocalPort = %v, want %v", state.LocalPort, wantPorts)
	}
	for i := range wantPorts {
		if state.LocalPort[i] != wantPorts[i] {
			t.Fatalf("LocalPort = %v, want %v", state.LocalPort, wantPorts)
		}
	}
	wantAddrs := []string{"10.0.0.0/8", "Any"}
	if len(state.RemoteAddress) != len(wantAddrs) {
		t.Fatalf("RemoteAddress = %v, want %v", state.RemoteAddress, wantAddrs)
	}
	for i := range wantAddrs {
		if state.RemoteAddress[i] != wantAddrs[i] {
			t.Fatalf("RemoteAddress = %v, want %v", state.RemoteAddress, wantAddrs)
		}
	}
}

func TestBuildFirewallParams_UpdateAlwaysEmitsDescription(t *testing.T) {
	// F04: Update must reset Description even when the plan is empty, otherwise
	// Windows keeps the previous value and the post-Update Read mismatches.
	empty := FirewallRuleInput{
		Name: "R", DisplayName: "R", Direction: "Inbound", Action: "Allow",
	}
	got := buildFirewallParams("update", "R", "PersistentStore", empty)
	if !strings.Contains(got, "Description = ''") {
		t.Errorf("update with empty description must emit Description = '':\n%s", got)
	}

	full := empty
	full.Description = "Kept text"
	got = buildFirewallParams("update", "R", "PersistentStore", full)
	if !strings.Contains(got, "Description = 'Kept text'") {
		t.Errorf("update must carry the description:\n%s", got)
	}

	// Create keeps the old behaviour: omit when empty (Windows default).
	got = buildFirewallParams("create", "R", "PersistentStore", empty)
	if strings.Contains(got, "Description") {
		t.Errorf("create with empty description must omit Description:\n%s", got)
	}
}

// #655: program/service/group values containing a quote, semicolon,
// $() subexpression or backtick are emitted as ONE psQuote literal
// (embedded single-quotes doubled), never as an unquoted fragment —
// this is what makes the relaxed structural validators safe.
func TestBuildFirewallParams_QuotesAdversarialValues(t *testing.T) {
	program := "C:\\a'b; $(whoami) `id`\\app.exe"
	service := "svc'; $(calc) `x`"
	group := "g'); $(x) `y`"
	input := FirewallRuleInput{
		Name: "R", DisplayName: "R", Direction: "Inbound", Action: "Allow",
		Program: program, Service: service, Group: group,
	}
	got := buildFirewallParams("create", "R", "PersistentStore", input)
	for _, want := range []string{
		"Program = 'C:\\a''b; $(whoami) `id`\\app.exe'",
		"Service = 'svc''; $(calc) `x`'",
		"Group = 'g''); $(x) `y`'",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing psQuote'd literal %q in params:\n%s", want, got)
		}
	}
	// The unescaped-quote forms must not appear: a bare ' would
	// terminate the literal and expose the payload as code.
	for _, frag := range []string{"C:\\a'b;", "svc';", "g');"} {
		if strings.Contains(got, frag) {
			t.Errorf("unquoted fragment %q leaked into params:\n%s", frag, got)
		}
	}
	if !strings.Contains(got, psQuote(program)) || !strings.Contains(got, psQuote(service)) || !strings.Contains(got, psQuote(group)) {
		t.Errorf("params must carry the exact psQuote rendering:\n%s", got)
	}
}

func TestBuildFirewallParams_CanonicalisesFilterSpellings(t *testing.T) {
	input := FirewallRuleInput{
		Name: "R", DisplayName: "R", Direction: "Inbound", Action: "Allow",
		Protocol: "tcp", LocalPort: []string{"55014-55014"},
	}
	got := buildFirewallParams("create", "R", "PersistentStore", input)
	if !strings.Contains(got, "Protocol = 'TCP'") {
		t.Errorf("protocol must be canonicalised to TCP:\n%s", got)
	}
	if !strings.Contains(got, "LocalPort = @('55014')") {
		t.Errorf("degenerate range must collapse to singleton:\n%s", got)
	}
	if strings.Contains(got, "55014-55014") {
		t.Errorf("raw degenerate range must not be sent:\n%s", got)
	}
}

func TestBuildFirewallParams_CanonicalisesAddresses(t *testing.T) {
	// Review blocker 2: buildFirewallParams must emit canonicalised
	// addresses (folded/sorted/deduped) so direct winclient callers never
	// send Windows-collapsible spellings such as " Any ".
	input := FirewallRuleInput{
		Name: "R", DisplayName: "R", Direction: "Inbound", Action: "Allow",
		LocalAddress:  []string{" 10.0.0.0/8 ", "any", "10.0.0.0/8"},
		RemoteAddress: []string{"192.168.1.1", " any "},
	}
	got := buildFirewallParams("create", "R", "PersistentStore", input)
	if !strings.Contains(got, "LocalAddress = @('10.0.0.0/8','Any')") {
		t.Errorf("local addresses must be trimmed, folded, deduped and sorted:\n%s", got)
	}
	if !strings.Contains(got, "RemoteAddress = @('192.168.1.1','Any')") {
		t.Errorf("remote addresses must be trimmed, folded and sorted:\n%s", got)
	}
}

// ---------------------------------------------------------------------------
// Management-path guard (#544)
// ---------------------------------------------------------------------------

// frStubManagementPath replaces the guard probe for one test and counts
// calls so tests can assert the probe never runs for non-risky shapes.
func frStubManagementPath(mp *ManagementPath, err error, calls *int) func() {
	prev := firewallRuleManagementPath
	firewallRuleManagementPath = func(_ context.Context, _ *Client) (*ManagementPath, error) {
		if calls != nil {
			*calls++
		}
		return mp, err
	}
	return func() { firewallRuleManagementPath = prev }
}

// frStubCountingRun stubs runPowerShell with a fixed ordered response list
// (the last entry replays) and counts dispatches, so tests can prove a
// refusal happens before the mutating script is dispatched.
func frStubCountingRun(responses []frResponse, runs *int) func() {
	i := 0
	return stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		*runs++
		r := responses[i]
		if i < len(responses)-1 {
			i++
		}
		return r.stdout, r.stderr, r.err
	})
}

// frPriorStateJSON returns a prior-rule payload (enabled inbound Allow on
// TCP/localPort) for guard classification tests.
func frPriorAllowJSON(localPort string) map[string]any {
	m := make(map[string]any, len(testFRStateData))
	for k, v := range testFRStateData {
		m[k] = v
	}
	m["local_port"] = []string{localPort}
	return m
}

// frNewClientCfg2222 returns a FirewallRuleClient whose configured SSH
// port is 2222, for configured-vs-actual port mismatch scenarios. The
// guard classifies shape-first and never reads the configured port, so
// these tests prove outcomes depend only on the probed server port.
func frNewClientCfg2222(t *testing.T) *FirewallRuleClient {
	t.Helper()
	c, err := New(Config{Host: "winfw01", Port: 2222, Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewFirewallRuleClient(c)
}

func TestFirewallPortCovers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ports []string
		port  int
		want  bool
	}{
		{"empty filter covers (omitted host-side)", nil, 22, true},
		{"empty non-nil slice covers", []string{}, 22, true},
		{"empty-string element covers (no usable token)", []string{""}, 22, true},
		{"Any keyword covers", []string{"Any"}, 22, true},
		{"any lowercase covers", []string{"any"}, 2222, true},
		{"star fails closed as covering", []string{"*"}, 22, true},
		{"single match", []string{"22"}, 22, true},
		{"single miss", []string{"443"}, 22, false},
		{"list match", []string{"80", "22"}, 22, true},
		{"list miss", []string{"80", "443"}, 22, false},
		{"range inclusive low", []string{"22-30"}, 22, true},
		{"range inclusive high", []string{"20-22"}, 22, true},
		{"range miss below", []string{"23-30"}, 22, false},
		{"range miss above", []string{"1-21"}, 22, false},
		{"degenerate range", []string{"22-22"}, 22, true},
		{"comma joined element", []string{"80,22"}, 22, true},
		{"whitespace trimmed", []string{" 22 "}, 22, true},
		{"keyword token fails closed", []string{"RPC"}, 22, true},
		{"LocalSubnet token fails closed", []string{"LocalSubnet"}, 22, true},
		{"unparseable token fails closed", []string{"ssh"}, 22, true},
		{"unparseable range fails closed", []string{"a-b"}, 22, true},
		// Reversed/out-of-range numerics flipped from "miss" to covering:
		// their semantics cannot be disproven, so the guard fails closed.
		{"reversed range fails closed as covering", []string{"30-20"}, 22, true},
		{"comma element with keyword token fails closed", []string{"80,RPC"}, 22, true},
		{"port 0 fails closed as covering", []string{"0"}, 22, true},
		{"port above 65535 fails closed as covering", []string{"65536"}, 22, true},
		{"range with lo below 1 fails closed as covering", []string{"0-80"}, 443, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := firewallPortCovers(tc.ports, tc.port); got != tc.want {
				t.Errorf("firewallPortCovers(%q, %d) = %v, want %v", tc.ports, tc.port, got, tc.want)
			}
		})
	}
}

func TestFirewallGuardPredicates(t *testing.T) {
	// Shape predicates are port-independent: a Block-shaped rule probes
	// even when its ports turn out not to cover the probed server port.
	block := FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"22"}}
	for _, tc := range []struct {
		name  string
		input FirewallRuleInput
		want  bool
	}{
		{"block TCP 22 nil enabled counts enabled", block, true},
		{"block any-protocol", FirewallRuleInput{Direction: "inbound", Action: "BLOCK", Protocol: "Any", LocalPort: []string{"22"}}, true},
		{"block empty protocol is Any", FirewallRuleInput{Direction: "Inbound", Action: "Block", LocalPort: []string{"22"}}, true},
		{"block numeric protocol 6 is TCP", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "6", LocalPort: []string{"22"}}, true},
		{"block disabled has no block shape", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"22"}, Enabled: BoolPtr(false)}, false},
		{"block UDP has no block shape", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "UDP", LocalPort: []string{"22"}}, false},
		{"block outbound has no block shape", FirewallRuleInput{Direction: "Outbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"22"}}, false},
		{"allow is not a block shape", FirewallRuleInput{Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"22"}}, false},
		{"block other port still has block shape", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"443"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := firewallBlockShape(tc.input); got != tc.want {
				t.Errorf("firewallBlockShape(%+v) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}

	// At helpers combine shape with port coverage at a specific port.
	otherPortBlock := FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"443"}}
	if firewallBlocksAt(otherPortBlock, 22) {
		t.Error("Block on 443 must not block port 22")
	}
	if !firewallBlocksAt(otherPortBlock, 443) {
		t.Error("Block on 443 must block port 443")
	}
	allow22 := FirewallRuleInput{Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"22"}}
	if !firewallAllowsAt(allow22, 22) || firewallAllowsAt(allow22, 2222) {
		t.Error("Allow on 22 must allow only port 22")
	}
	// #559 directional split: keyword ports count as covering for a
	// proposed Block (fail closed) and for the prior rule, but NOT as
	// provably covering for a proposed Allow — moving the managed SSH
	// Allow from 22 to RPC must trip the allow-removal refusal.
	allowRPC := FirewallRuleInput{Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"RPC"}}
	if firewallAllowsAt(allowRPC, 22) {
		t.Error("proposed Allow on RPC must not provably allow port 22")
	}
	blockRPC := FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"RPC"}}
	if !firewallBlocksAt(blockRPC, 22) {
		t.Error("proposed Block on RPC must still fail closed as blocking port 22")
	}
	priorRPC := &FirewallRuleState{Enabled: true, Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"RPC"}}
	if !firewallPriorAllowsAt(priorRPC, 22) {
		t.Error("prior Allow on RPC must still count as covering (fail-closed prior side)")
	}
	if !firewallPortProvablyCovers(nil, 22) || !firewallPortProvablyCovers([]string{"Any"}, 22) ||
		!firewallPortProvablyCovers([]string{"20-30"}, 22) || firewallPortProvablyCovers([]string{"ssh"}, 22) ||
		firewallPortProvablyCovers([]string{"65536"}, 22) {
		t.Error("firewallPortProvablyCovers: empty/Any/range cover; keyword/garbage/out-of-range do not")
	}
	// 0-starting ranges are valid config and provably cover real ports.
	if !firewallPortProvablyCovers([]string{"0-65535"}, 22) || !firewallPortProvablyCovers([]string{"0-22"}, 22) {
		t.Error("firewallPortProvablyCovers: 0-bounded ranges must cover")
	}
	prior := &FirewallRuleState{Enabled: true, Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"22"}}
	if !firewallPriorAllowingShape(prior) || !firewallPriorAllowsAt(prior, 22) || firewallPriorAllowsAt(prior, 443) {
		t.Error("prior Allow on 22: shape true, allowsAt(22) true, allowsAt(443) false expected")
	}
	if firewallPriorAllowingShape(nil) {
		t.Error("nil prior must never have the allowing shape")
	}

	for _, tc := range []struct {
		protocol string
		want     bool
	}{
		{"", true}, {"Any", true}, {"TCP", true}, {"tcp", true}, {"6", true},
		{"UDP", false}, {"17", false}, {"ICMPv4", false}, {"47", false},
	} {
		if got := firewallProtocolCoversTCP(tc.protocol); got != tc.want {
			t.Errorf("firewallProtocolCoversTCP(%q) = %v, want %v", tc.protocol, got, tc.want)
		}
	}
}

func TestFirewallCreate_GuardBlockCoveringRefused(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOKNull()}}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

	_, err := fw.Create(context.Background(), FirewallRuleInput{
		Name: "LOCKOUT", DisplayName: "Lockout", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"22"}, PolicyStore: "PersistentStore",
	})
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
		t.Fatalf("expected management_path_at_risk, got %v", err)
	}
	if !errors.Is(err, ErrFirewallRuleMgmtAtRisk) {
		t.Errorf("errors.Is must match the ErrFirewallRuleMgmtAtRisk sentinel: %v", err)
	}
	if !strings.Contains(err.Error(), "unsafe_skip_management_check") {
		t.Errorf("refusal must name the escape hatch: %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("one management probe per risky operation, got %d", mgmtCalls)
	}
	if runs != 0 {
		t.Errorf("guard must refuse before the create script is dispatched, got %d dispatches", runs)
	}
}

func TestFirewallCreate_GuardUnknownFailClosed(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOKNull()}}, &runs)()
	defer frStubManagementPath(nil, NewManagementPathError(ManagementPathErrorUnknown, "no SSH_CONNECTION", nil, nil), nil)()

	_, err := fw.Create(context.Background(), FirewallRuleInput{
		Name: "LOCKOUT", DisplayName: "Lockout", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"22"}, PolicyStore: "PersistentStore",
	})
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtUnknown) {
		t.Fatalf("expected management_path_unknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "unsafe_skip_management_check") {
		t.Errorf("refusal must name the escape hatch: %v", err)
	}
	if runs != 0 {
		t.Errorf("unknown path must refuse before dispatch, got %d dispatches", runs)
	}
}

func TestFirewallCreate_UnsafeSkipBypassesGuard(t *testing.T) {
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, nil)},
		{stdout: frOK(t, testFRStateData)},
	})()
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

	state, err := fw.Create(context.Background(), FirewallRuleInput{
		Name: "LOCKOUT", DisplayName: "Lockout", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"22"}, PolicyStore: "PersistentStore",
		UnsafeSkipManagementCheck: true,
	})
	if err != nil {
		t.Fatalf("Create with skip: %v", err)
	}
	if state == nil {
		t.Fatal("expected state")
	}
	if mgmtCalls != 0 {
		t.Errorf("skip must bypass the probe entirely, got %d probes", mgmtCalls)
	}
}

func TestFirewallCreate_GuardNonRiskyNoProbe(t *testing.T) {
	// Only non-Block-shaped creates skip the probe. A Block-shaped rule
	// on another port probes once and proceeds when the probed port is
	// not covered (see TestFirewallCreate_GuardCfgPortDiffersFromActualPort
	// and the reverse-mismatch test).
	for _, tc := range []struct {
		name  string
		input FirewallRuleInput
	}{
		{"allow covering", FirewallRuleInput{Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"22"}}},
		{"block outbound", FirewallRuleInput{Direction: "Outbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"22"}}},
		{"block UDP", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "UDP", LocalPort: []string{"22"}}},
		{"block disabled", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"22"}, Enabled: BoolPtr(false)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw := frNewClient(t)
			defer frStubSequence([]frResponse{
				{stdout: frOK(t, nil)},
				{stdout: frOK(t, testFRStateData)},
			})()
			var mgmtCalls int
			defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

			tc.input.Name = "RULE"
			tc.input.DisplayName = "Rule"
			tc.input.PolicyStore = "PersistentStore"
			if _, err := fw.Create(context.Background(), tc.input); err != nil {
				t.Fatalf("non-risky Create: %v", err)
			}
			if mgmtCalls != 0 {
				t.Errorf("non-risky create must not probe, got %d probes", mgmtCalls)
			}
		})
	}
}

func TestFirewallCreate_GuardCfgPortDiffersFromActualPort(t *testing.T) {
	// The configured port (22 here) is covered by the Block rule, but the
	// session actually arrived on 2222: re-evaluation against the probed
	// server port un-risks the create.
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, nil)},
		{stdout: frOK(t, testFRStateData)},
	})()
	mp := testManagementPath()
	mp.ServerPort = 2222
	var mgmtCalls int
	defer frStubManagementPath(mp, nil, &mgmtCalls)()

	if _, err := fw.Create(context.Background(), FirewallRuleInput{
		Name: "RULE", DisplayName: "Rule", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"22"}, PolicyStore: "PersistentStore",
	}); err != nil {
		t.Fatalf("block covering only the configured (not actual) port must proceed: %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("Block shape probes once, got %d", mgmtCalls)
	}
}

func TestFirewallUpdate_GuardRefusedTransitions(t *testing.T) {
	priorCovering := frOK(t, frPriorAllowJSON("22"))
	for _, tc := range []struct {
		name     string
		input    FirewallRuleInput
		wantRuns int
	}{
		{"allow to block covering", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"22"}}, 0},
		{"allow22 to block443 composed prior check (probe reused, prior read only)", FirewallRuleInput{Direction: "Inbound", Action: "Block", Protocol: "TCP", LocalPort: []string{"443"}}, 1},
		{"allow disabled", FirewallRuleInput{Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"22"}, Enabled: BoolPtr(false)}, 1},
		{"allow port moved away", FirewallRuleInput{Direction: "Inbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"443"}, Enabled: BoolPtr(true)}, 1},
		{"allow protocol moved to UDP", FirewallRuleInput{Direction: "Inbound", Action: "Allow", Protocol: "UDP", LocalPort: []string{"22"}, Enabled: BoolPtr(true)}, 1},
		{"allow direction moved outbound", FirewallRuleInput{Direction: "Outbound", Action: "Allow", Protocol: "TCP", LocalPort: []string{"22"}, Enabled: BoolPtr(true)}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw := frNewClient(t)
			runs := 0
			defer frStubCountingRun([]frResponse{{stdout: priorCovering}}, &runs)()
			var mgmtCalls int
			defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

			tc.input.Name = "SSH-ALLOW"
			tc.input.DisplayName = "SSH Allow"
			tc.input.PolicyStore = "PersistentStore"
			_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", tc.input)
			if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
				t.Fatalf("expected management_path_at_risk, got %v", err)
			}
			if !strings.Contains(err.Error(), "unsafe_skip_management_check") {
				t.Errorf("refusal must name the escape hatch: %v", err)
			}
			if mgmtCalls != 1 {
				t.Errorf("one management probe per risky operation, got %d", mgmtCalls)
			}
			if runs != tc.wantRuns {
				t.Errorf("guard must refuse before the update script: want %d dispatches (prior reads only), got %d", tc.wantRuns, runs)
			}
		})
	}
}

// #559 directional guard at operation level: moving the covering
// SSH Allow from port 22 to a keyword port (RPC, declarable since
// #559) loses provable coverage and must be refused; keeping the
// identical keyword port filter retains coverage by equality and
// must proceed.
func TestFirewallUpdate_GuardKeywordPortsDirectional(t *testing.T) {
	t.Run("allow 22 to RPC refused", func(t *testing.T) {
		fw := frNewClient(t)
		runs := 0
		defer frStubCountingRun([]frResponse{{stdout: frOK(t, frPriorAllowJSON("22"))}}, &runs)()
		var mgmtCalls int
		defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

		_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", FirewallRuleInput{
			Name: "SSH-ALLOW", DisplayName: "SSH Allow", Direction: "Inbound", Action: "Allow",
			Protocol: "TCP", LocalPort: []string{"RPC"}, PolicyStore: "PersistentStore",
		})
		if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
			t.Fatalf("expected management_path_at_risk, got %v", err)
		}
		if runs != 1 {
			t.Errorf("guard must refuse before the update script (prior read only), got %d dispatches", runs)
		}
		if mgmtCalls != 1 {
			t.Errorf("one management probe expected, got %d", mgmtCalls)
		}
	})

	t.Run("allow RPC to identical RPC retained", func(t *testing.T) {
		fw := frNewClient(t)
		runs := 0
		defer frStubCountingRun([]frResponse{
			{stdout: frOK(t, frPriorAllowJSON("RPC"))}, // prior read
			{stdout: frOK(t, nil)},                     // update script
			{stdout: frOK(t, frPriorAllowJSON("RPC"))}, // read-back
		}, &runs)()
		var mgmtCalls int
		defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

		if _, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", FirewallRuleInput{
			Name: "SSH-ALLOW", DisplayName: "SSH Allow", Direction: "Inbound", Action: "Allow",
			Protocol: "TCP", LocalPort: []string{"RPC"}, PolicyStore: "PersistentStore",
		}); err != nil {
			t.Fatalf("identical-port retention must proceed: %v", err)
		}
		if runs != 3 {
			t.Errorf("prior + update + read-back = 3 dispatches, got %d", runs)
		}
	})
}

func TestFirewallUpdate_GuardSteadyAllowAbsentPriorNoProbe(t *testing.T) {
	// Shape-first flow: every non-Block update reads the prior rule
	// (dispatch 1). Here the stubbed prior is absent, so the update
	// proceeds unprobed (probe == 0, dispatches = prior + update +
	// read-back = 3). The genuine steady case with an Allow-shaped prior
	// probes once and proceeds because the new shape still allows the
	// probed port — see TestFirewallUpdate_GuardReverseMismatch.
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{
		{stdout: frOKNull()}, // prior read: absent
		{stdout: frOK(t, nil)},
		{stdout: frOK(t, frPriorAllowJSON("22"))},
	}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

	_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", FirewallRuleInput{
		Name: "SSH-ALLOW", DisplayName: "SSH Allow", Direction: "Inbound", Action: "Allow",
		Protocol: "TCP", LocalPort: []string{"22"}, PolicyStore: "PersistentStore",
	})
	if err != nil {
		t.Fatalf("steady covering Allow update: %v", err)
	}
	if mgmtCalls != 0 {
		t.Errorf("absent prior must not probe, got %d probes", mgmtCalls)
	}
	if runs != 3 {
		t.Errorf("non-Block update must read the prior rule first (prior + update + read-back = 3 dispatches), got %d", runs)
	}
}

func TestFirewallUpdate_GuardPriorAbsentProceeds(t *testing.T) {
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOKNull()}, // prior read: absent
		{stdout: frOK(t, nil)},
		{stdout: frOK(t, frPriorAllowJSON("443"))},
	})()
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

	// The new shape is an Allow on another port, but there is no prior
	// rule to lose: proceed (the host Set errors as before the guard when
	// the rule really is absent).
	_, err := fw.Update(context.Background(), "GONE", "PersistentStore", FirewallRuleInput{
		Name: "GONE", DisplayName: "Gone", Direction: "Inbound", Action: "Allow",
		Protocol: "TCP", LocalPort: []string{"443"}, PolicyStore: "PersistentStore",
	})
	if err != nil {
		t.Fatalf("absent prior must proceed: %v", err)
	}
	if mgmtCalls != 0 {
		t.Errorf("absent prior must not probe, got %d probes", mgmtCalls)
	}
}

func TestFirewallUpdate_GuardPriorReadErrorFailClosed(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frErr(t, "permission_denied", "access denied")}}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

	_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", FirewallRuleInput{
		Name: "SSH-ALLOW", DisplayName: "SSH Allow", Direction: "Inbound", Action: "Allow",
		Protocol: "TCP", LocalPort: []string{"443"}, PolicyStore: "PersistentStore",
	})
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtUnknown) {
		t.Fatalf("prior read failure must fail closed as management_path_unknown, got %v", err)
	}
	if mgmtCalls != 0 {
		t.Errorf("prior read failure refuses before probing, got %d probes", mgmtCalls)
	}
	if runs != 1 {
		t.Errorf("only the prior read may dispatch, got %d", runs)
	}
}

func TestFirewallDelete_GuardCoveringAllowRefused(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOK(t, frPriorAllowJSON("22"))}}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

	err := fw.Delete(context.Background(), "SSH-ALLOW", "PersistentStore", false)
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
		t.Fatalf("expected management_path_at_risk, got %v", err)
	}
	if !strings.Contains(err.Error(), "unsafe_skip_management_check") {
		t.Errorf("refusal must name the escape hatch: %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("one management probe per risky operation, got %d", mgmtCalls)
	}
	if runs != 1 {
		t.Errorf("guard must refuse before the delete script (prior read only), got %d dispatches", runs)
	}
}

func TestFirewallDelete_GuardNonCoveringAndAbsentProceed(t *testing.T) {
	// An Allow-shaped prior on other ports probes once (shape is
	// port-independent) and proceeds when the probed port is not covered;
	// an absent prior proceeds unprobed.
	for _, tc := range []struct {
		name       string
		prior      string
		wantProbes int
	}{
		{"non-covering allow", frOK(t, frPriorAllowJSON("443")), 1},
		{"absent rule", frOKNull(), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw := frNewClient(t)
			defer frStubSequence([]frResponse{
				{stdout: tc.prior},
				{stdout: frOK(t, nil)},
			})()
			var mgmtCalls int
			defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

			if err := fw.Delete(context.Background(), "RULE", "PersistentStore", false); err != nil {
				t.Fatalf("Delete: %v", err)
			}
			if mgmtCalls != tc.wantProbes {
				t.Errorf("delete of %s: want %d probes, got %d", tc.name, tc.wantProbes, mgmtCalls)
			}
		})
	}
}

func TestFirewallDelete_UnsafeSkipBypassesGuard(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOK(t, nil)}}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

	if err := fw.Delete(context.Background(), "SSH-ALLOW", "PersistentStore", true); err != nil {
		t.Fatalf("Delete with skip: %v", err)
	}
	if mgmtCalls != 0 {
		t.Errorf("skip must bypass the probe entirely, got %d probes", mgmtCalls)
	}
	if runs != 1 {
		t.Errorf("skip must not even read the prior rule (delete script only), got %d dispatches", runs)
	}
}

func TestFirewallDelete_GuardPriorReadErrorFailClosed(t *testing.T) {
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{{stdout: frErr(t, "permission_denied", "access denied")}})()
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

	err := fw.Delete(context.Background(), "SSH-ALLOW", "PersistentStore", false)
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtUnknown) {
		t.Fatalf("prior read failure must fail closed as management_path_unknown, got %v", err)
	}
	if mgmtCalls != 0 {
		t.Errorf("prior read failure refuses before probing, got %d probes", mgmtCalls)
	}
}

func TestFirewallDelete_GuardUnknownPathFailClosed(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOK(t, frPriorAllowJSON("22"))}}, &runs)()
	defer frStubManagementPath(nil, NewManagementPathError(ManagementPathErrorUnknown, "no path", nil, nil), nil)()

	err := fw.Delete(context.Background(), "SSH-ALLOW", "PersistentStore", false)
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtUnknown) {
		t.Fatalf("expected management_path_unknown, got %v", err)
	}
	if runs != 1 {
		t.Errorf("unknown path must refuse before the delete script (prior read only), got %d dispatches", runs)
	}
}

func TestFirewallDelete_GuardCfgPortDiffersFromActualPort(t *testing.T) {
	// Prior Allow covers the configured port 22 but the session arrived on
	// 2222: re-evaluation against the probed server port un-risks the
	// delete.
	fw := frNewClient(t)
	defer frStubSequence([]frResponse{
		{stdout: frOK(t, frPriorAllowJSON("22"))},
		{stdout: frOK(t, nil)},
	})()
	mp := testManagementPath()
	mp.ServerPort = 2222
	var mgmtCalls int
	defer frStubManagementPath(mp, nil, &mgmtCalls)()

	if err := fw.Delete(context.Background(), "SSH-ALLOW", "PersistentStore", false); err != nil {
		t.Fatalf("prior covering only the configured (not actual) port must proceed: %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("Allow-shaped prior probes once, got %d", mgmtCalls)
	}
}

// ---------------------------------------------------------------------------
// Reverse configured/actual port mismatch (#544 review): the configured
// port is 2222 while the session actually arrived on 22
// (testManagementPath). Shape-first classification must probe and judge
// coverage against the probed port 22 — the direction a
// configured-port-first classification would fail open.
// ---------------------------------------------------------------------------

func TestFirewallCreate_GuardReverseMismatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		port     string
		wantErr  bool
		wantRuns int
	}{
		{"block actual port 22 refused", "22", true, 0},
		{"block configured port 2222 only proceeds after probe", "2222", false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw := frNewClientCfg2222(t)
			runs := 0
			defer frStubCountingRun([]frResponse{
				{stdout: frOK(t, nil)},
				{stdout: frOK(t, testFRStateData)},
			}, &runs)()
			var mgmtCalls int
			defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

			_, err := fw.Create(context.Background(), FirewallRuleInput{
				Name: "RULE", DisplayName: "Rule", Direction: "Inbound", Action: "Block",
				Protocol: "TCP", LocalPort: []string{tc.port}, PolicyStore: "PersistentStore",
			})
			if tc.wantErr {
				if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
					t.Fatalf("expected management_path_at_risk, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("block covering only the configured port must proceed after probe: %v", err)
			}
			if mgmtCalls != 1 {
				t.Errorf("Block shape probes exactly once, got %d", mgmtCalls)
			}
			if runs != tc.wantRuns {
				t.Errorf("want %d dispatches, got %d", tc.wantRuns, runs)
			}
		})
	}
}

func TestFirewallUpdate_GuardReverseMismatch(t *testing.T) {
	t.Run("disable covering allow refused", func(t *testing.T) {
		fw := frNewClientCfg2222(t)
		runs := 0
		defer frStubCountingRun([]frResponse{{stdout: frOK(t, frPriorAllowJSON("22"))}}, &runs)()
		var mgmtCalls int
		defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

		_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", FirewallRuleInput{
			Name: "SSH-ALLOW", DisplayName: "SSH Allow", Direction: "Inbound", Action: "Allow",
			Protocol: "TCP", LocalPort: []string{"22"}, Enabled: BoolPtr(false), PolicyStore: "PersistentStore",
		})
		if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
			t.Fatalf("expected management_path_at_risk, got %v", err)
		}
		if mgmtCalls != 1 {
			t.Errorf("Allow-shaped prior probes exactly once, got %d", mgmtCalls)
		}
		if runs != 1 {
			t.Errorf("guard must refuse before the update script (prior read only), got %d dispatches", runs)
		}
	})

	t.Run("steady allow proceeds after probe", func(t *testing.T) {
		fw := frNewClientCfg2222(t)
		runs := 0
		defer frStubCountingRun([]frResponse{
			{stdout: frOK(t, frPriorAllowJSON("22"))}, // prior read
			{stdout: frOK(t, nil)},                    // update script
			{stdout: frOK(t, frPriorAllowJSON("22"))}, // read-back
		}, &runs)()
		var mgmtCalls int
		defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

		_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", FirewallRuleInput{
			Name: "SSH-ALLOW", DisplayName: "SSH Allow", Direction: "Inbound", Action: "Allow",
			Protocol: "TCP", LocalPort: []string{"22"}, Enabled: BoolPtr(true), PolicyStore: "PersistentStore",
		})
		if err != nil {
			t.Fatalf("steady Allow covering the probed port must proceed: %v", err)
		}
		if mgmtCalls != 1 {
			t.Errorf("Allow-shaped prior probes exactly once, got %d", mgmtCalls)
		}
		if runs != 3 {
			t.Errorf("want prior + update + read-back = 3 dispatches, got %d", runs)
		}
	})
}

func TestFirewallDelete_GuardReverseMismatch(t *testing.T) {
	fw := frNewClientCfg2222(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOK(t, frPriorAllowJSON("22"))}}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

	err := fw.Delete(context.Background(), "SSH-ALLOW", "PersistentStore", false)
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
		t.Fatalf("expected management_path_at_risk, got %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("Allow-shaped prior probes exactly once, got %d", mgmtCalls)
	}
	if runs != 1 {
		t.Errorf("guard must refuse before the delete script (prior read only), got %d dispatches", runs)
	}
}

func TestFirewallUpdate_UnsafeSkipBypassesGuard(t *testing.T) {
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{
		{stdout: frOK(t, nil)},
		{stdout: frOK(t, testFRStateData)},
	}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(nil, errors.New("must not be called"), &mgmtCalls)()

	// Even a Block-shaped input bypasses entirely: no probe and no prior
	// read — dispatches are the update script and its read-back only.
	_, err := fw.Update(context.Background(), "LOCKOUT", "PersistentStore", FirewallRuleInput{
		Name: "LOCKOUT", DisplayName: "Lockout", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"22"}, PolicyStore: "PersistentStore",
		UnsafeSkipManagementCheck: true,
	})
	if err != nil {
		t.Fatalf("Update with skip: %v", err)
	}
	if mgmtCalls != 0 {
		t.Errorf("skip must bypass the probe entirely, got %d probes", mgmtCalls)
	}
	if runs != 2 {
		t.Errorf("skip must not read the prior rule (update + read-back = 2 dispatches), got %d", runs)
	}
}

// ---------------------------------------------------------------------------
// Composed Update Block branch (#544 review): a Block-shaped update that
// does not cover the probed port must still face the prior-Allow check,
// reusing the single probe.
// ---------------------------------------------------------------------------

func TestFirewallUpdate_GuardBlockOtherPortRemovesAllowRefused(t *testing.T) {
	// Prior Allow on 22 is load-bearing; flipping it to Block on 443 does
	// not block port 22 directly (blocksAt is false) but removes the
	// Allow coverage, so the composed prior check must refuse — with
	// exactly one probe and only the prior read dispatched.
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOK(t, frPriorAllowJSON("22"))}}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

	_, err := fw.Update(context.Background(), "SSH-ALLOW", "PersistentStore", FirewallRuleInput{
		Name: "SSH-ALLOW", DisplayName: "SSH Allow", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"443"}, PolicyStore: "PersistentStore",
	})
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtAtRisk) {
		t.Fatalf("expected management_path_at_risk, got %v", err)
	}
	if !strings.Contains(err.Error(), "unsafe_skip_management_check") {
		t.Errorf("refusal must name the escape hatch: %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("composed guard must probe exactly once (reused for the prior check), got %d", mgmtCalls)
	}
	if runs != 1 {
		t.Errorf("guard must refuse before the update script (prior read only), got %d dispatches", runs)
	}
}

func TestFirewallUpdate_GuardBlockOtherPortPriorBlockProceeds(t *testing.T) {
	// Prior is already Block on 443 (no Allow coverage to lose): the
	// Block-shaped update probes once, does not cover the probed port,
	// falls through to the prior check, and proceeds.
	fw := frNewClient(t)
	priorBlock := frPriorAllowJSON("443")
	priorBlock["action"] = "Block"
	runs := 0
	defer frStubCountingRun([]frResponse{
		{stdout: frOK(t, priorBlock)}, // prior read
		{stdout: frOK(t, nil)},        // update script
		{stdout: frOK(t, priorBlock)}, // read-back
	}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(testManagementPath(), nil, &mgmtCalls)()

	_, err := fw.Update(context.Background(), "BLOCK-RULE", "PersistentStore", FirewallRuleInput{
		Name: "BLOCK-RULE", DisplayName: "Block Rule", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"443"}, PolicyStore: "PersistentStore",
	})
	if err != nil {
		t.Fatalf("Block-on-other-ports update over a Block prior must proceed: %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("Block shape probes exactly once, got %d", mgmtCalls)
	}
	if runs != 3 {
		t.Errorf("want prior + update + read-back = 3 dispatches, got %d", runs)
	}
}

func TestFirewallCreate_GuardNilManagementPathFailClosed(t *testing.T) {
	// A probe returning (nil, nil) must fail closed as
	// management_path_unknown, never proceed.
	fw := frNewClient(t)
	runs := 0
	defer frStubCountingRun([]frResponse{{stdout: frOKNull()}}, &runs)()
	var mgmtCalls int
	defer frStubManagementPath(nil, nil, &mgmtCalls)()

	_, err := fw.Create(context.Background(), FirewallRuleInput{
		Name: "LOCKOUT", DisplayName: "Lockout", Direction: "Inbound", Action: "Block",
		Protocol: "TCP", LocalPort: []string{"22"}, PolicyStore: "PersistentStore",
	})
	if !IsFirewallRuleError(err, FirewallRuleErrorMgmtUnknown) {
		t.Fatalf("nil management path must fail closed as management_path_unknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "unsafe_skip_management_check") {
		t.Errorf("refusal must name the escape hatch: %v", err)
	}
	if mgmtCalls != 1 {
		t.Errorf("one probe attempted, got %d", mgmtCalls)
	}
	if runs != 0 {
		t.Errorf("nil path must refuse before dispatch, got %d dispatches", runs)
	}
}
