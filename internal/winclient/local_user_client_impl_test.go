// Package winclient — unit tests for LocalUserClientImpl.
//
// Coverage targets: local_user.go ≥ 85%, local_user_helpers.go ≥ 85%.
//
// Tests stub the package-level runPowerShell and runPSInput hooks so no real
// SSH connection is required. Edge cases covered:
//
//	EC-1  Create: name collision (already_exists)
//	EC-2  Delete: built-in RID guard (500/501/503/504) → builtin_account
//	EC-3  Read: user not found → (nil, nil) — not an error
//	EC-5  Rename: target name conflict (rename_conflict)
//	EC-6  SetPassword: password injected via stdin, plaintext never in logs
//	EC-7  Context cancellation (timeout) → LocalUserErrorUnknown
//	EC-9  AccessDenied → permission_denied
//	EC-10 Invalid name → invalid_name
//	parseLUEnvelope: missing JSON, malformed JSON
//	parseUserData: all fields including null/non-null dates, SID inversion
//	mapLUKind: all 8 kinds + unknown fallback
//	LocalUserError: Error(), Unwrap(), Is(), sentinels, IsLocalUserError()
//	ResolveLocalUserSID: SID vs name routing
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

func newLUTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Host:                  "winlu01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// stubLURun replaces runPowerShell for the duration of a test.
func stubLURun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runPowerShell
	runPowerShell = fn
	return func() { runPowerShell = prev }
}

// stubLUInput replaces runPSInput for the duration of a test.
func stubLUInput(fn func(ctx context.Context, c *Client, script, stdin string) (string, string, error)) func() {
	prev := runPSInput
	runPSInput = fn
	return func() { runPSInput = prev }
}

// luOK returns a JSON ok-envelope with arbitrary data.
func luOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("luOK marshal: %v", err)
	}
	return string(b) + "\n"
}

// luErr returns a JSON err-envelope.
func luErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("luErr marshal: %v", err)
	}
	return string(b) + "\n"
}

// fakeUserData returns the JSON shape produced by Get-UserData.
func fakeUserData(name, sid string) map[string]any {
	return map[string]any{
		"Name":                  name,
		"FullName":              "Full " + name,
		"Description":           "desc",
		"Enabled":               true,
		"PasswordNeverExpires":  false,
		"UserMayChangePassword": true,
		"AccountExpires":        nil,
		"LastLogon":             nil,
		"PasswordLastSet":       "2026-01-01T00:00:00Z",
		"PrincipalSource":       "Local",
		"SID":                   sid,
	}
}

// newLUClient wraps newLUTestClient + NewLocalUserClient.
func newLUClient(t *testing.T) *LocalUserClientImpl {
	t.Helper()
	c := newLUTestClient(t)
	return NewLocalUserClient(c)
}

// ---------------------------------------------------------------------------
// LocalUserError type coverage
// ---------------------------------------------------------------------------

func TestLocalUserError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("transport-fail")
	e := NewLocalUserError(LocalUserErrorPermission, "access denied", cause,
		map[string]string{"host": "winlu01", "operation": "create"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap() must return underlying cause")
	}
	msg := e.Error()
	if !strings.Contains(msg, "permission_denied") {
		t.Errorf("Error() missing kind: %q", msg)
	}
	if !strings.Contains(msg, "access denied") {
		t.Errorf("Error() missing message: %q", msg)
	}
	if !strings.Contains(msg, "transport-fail") {
		t.Errorf("Error() missing cause: %q", msg)
	}

	// No-cause variant must not leak "<nil>".
	e2 := NewLocalUserError(LocalUserErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error() leaks <nil>: %q", e2.Error())
	}
}

func TestLocalUserError_Is_And_IsLocalUserError(t *testing.T) {
	e := NewLocalUserError(LocalUserErrorBuiltinAccount, "builtin", nil, nil)

	if !errors.Is(e, ErrLocalUserBuiltinAccount) {
		t.Error("errors.Is(ErrLocalUserBuiltinAccount) must be true")
	}
	if errors.Is(e, ErrLocalUserNotFound) {
		t.Error("errors.Is across kinds must be false")
	}
	if !IsLocalUserError(e, LocalUserErrorBuiltinAccount) {
		t.Error("IsLocalUserError() must be true for matching kind")
	}
	if IsLocalUserError(errors.New("plain"), LocalUserErrorBuiltinAccount) {
		t.Error("IsLocalUserError() on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is() against non-LocalUserError must be false")
	}
}

func TestLocalUserError_Sentinels(t *testing.T) {
	pairs := []struct {
		s    *LocalUserError
		kind LocalUserErrorKind
	}{
		{ErrLocalUserNotFound, LocalUserErrorNotFound},
		{ErrLocalUserAlreadyExists, LocalUserErrorAlreadyExists},
		{ErrLocalUserBuiltinAccount, LocalUserErrorBuiltinAccount},
		{ErrLocalUserRenameConflict, LocalUserErrorRenameConflict},
		{ErrLocalUserPasswordPolicy, LocalUserErrorPasswordPolicy},
		{ErrLocalUserPermission, LocalUserErrorPermission},
		{ErrLocalUserInvalidName, LocalUserErrorInvalidName},
		{ErrLocalUserUnknown, LocalUserErrorUnknown},
	}
	for _, p := range pairs {
		if p.s.Kind != string(p.kind) {
			t.Errorf("sentinel kind = %q, want %q", p.s.Kind, p.kind)
		}
	}
}

// ---------------------------------------------------------------------------
// mapLUKind — all branches
// ---------------------------------------------------------------------------

func TestMapLUKind(t *testing.T) {
	cases := map[string]LocalUserErrorKind{
		"not_found":         LocalUserErrorNotFound,
		"already_exists":    LocalUserErrorAlreadyExists,
		"builtin_account":   LocalUserErrorBuiltinAccount,
		"rename_conflict":   LocalUserErrorRenameConflict,
		"password_policy":   LocalUserErrorPasswordPolicy,
		"permission_denied": LocalUserErrorPermission,
		"invalid_name":      LocalUserErrorInvalidName,
		"unknown":           LocalUserErrorUnknown,
		"":                  LocalUserErrorUnknown,
		"totally_unknown":   LocalUserErrorUnknown,
	}
	for in, want := range cases {
		if got := mapLUKind(in); got != want {
			t.Errorf("mapLUKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// parseUserData — happy path + edge cases
// ---------------------------------------------------------------------------

func TestParseUserData_HappyPath(t *testing.T) {
	raw, _ := json.Marshal(fakeUserData("alice", "S-1-5-21-111-222-333-1001"))
	us, err := parseUserData("test", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if us.Name != "alice" {
		t.Errorf("Name = %q", us.Name)
	}
	if us.SID != "S-1-5-21-111-222-333-1001" {
		t.Errorf("SID = %q", us.SID)
	}
	// UserMayChangePassword=true in data → UserMayNotChangePassword=false in state
	if us.UserMayNotChangePassword {
		t.Error("UserMayNotChangePassword should be false when UserMayChangePassword=true")
	}
	// AccountExpires=null → AccountNeverExpires=true
	if !us.AccountNeverExpires {
		t.Error("AccountNeverExpires must be true when AccountExpires is null")
	}
	if us.AccountExpires != "" {
		t.Errorf("AccountExpires should be empty, got %q", us.AccountExpires)
	}
	// PasswordLastSet non-null
	if us.PasswordLastSet == "" {
		t.Error("PasswordLastSet should be set")
	}
	// LastLogon null → empty
	if us.LastLogon != "" {
		t.Errorf("LastLogon should be empty, got %q", us.LastLogon)
	}
}

func TestParseUserData_WithAccountExpires(t *testing.T) {
	data := fakeUserData("bob", "S-1-5-21-1-2-3-1002")
	exp := "2028-01-01T00:00:00Z"
	data["AccountExpires"] = exp
	raw, _ := json.Marshal(data)
	us, err := parseUserData("test", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if us.AccountNeverExpires {
		t.Error("AccountNeverExpires must be false when AccountExpires is set")
	}
	if us.AccountExpires != exp {
		t.Errorf("AccountExpires = %q, want %q", us.AccountExpires, exp)
	}
}

func TestParseUserData_UserMayNotChangePassword_Inversion(t *testing.T) {
	data := fakeUserData("carol", "S-1-5-21-1-2-3-1003")
	data["UserMayChangePassword"] = false
	raw, _ := json.Marshal(data)
	us, err := parseUserData("test", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !us.UserMayNotChangePassword {
		t.Error("UserMayNotChangePassword must be true when UserMayChangePassword=false")
	}
}

func TestParseUserData_EmptySID_Error(t *testing.T) {
	data := fakeUserData("ghost", "")
	raw, _ := json.Marshal(data)
	_, err := parseUserData("test", json.RawMessage(raw))
	if err == nil {
		t.Fatal("expected error for empty SID")
	}
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("wrong error kind: %v", err)
	}
}

func TestParseUserData_InvalidJSON(t *testing.T) {
	_, err := parseUserData("test", json.RawMessage(`{not-json`))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

// ---------------------------------------------------------------------------
// parseLUEnvelope — missing JSON, malformed JSON
// ---------------------------------------------------------------------------

func TestParseLUEnvelope_NoJSON(t *testing.T) {
	lc := newLUClient(t)
	err := lc.parseLUEnvelope("test_op", "key1", "no json here\n", "")
	if err == nil {
		t.Fatal("expected error for missing JSON envelope")
	}
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown kind, got: %v", err)
	}
}

func TestParseLUEnvelope_MalformedJSON(t *testing.T) {
	lc := newLUClient(t)
	err := lc.parseLUEnvelope("test_op", "key1", "{broken\n", "")
	if err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown kind, got: %v", err)
	}
}

func TestParseLUEnvelope_ErrorEnvelope(t *testing.T) {
	lc := newLUClient(t)
	b, _ := json.Marshal(map[string]any{
		"ok": false, "kind": "permission_denied", "message": "access denied",
		"context": map[string]string{},
	})
	err := lc.parseLUEnvelope("test_op", "key1", string(b)+"\n", "")
	if err == nil {
		t.Fatal("expected error from err-envelope")
	}
	if !IsLocalUserError(err, LocalUserErrorPermission) {
		t.Errorf("expected permission_denied, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// runLUEnvelope — transport error + context cancellation
// ---------------------------------------------------------------------------

func TestRunLUEnvelope_TransportError(t *testing.T) {
	lc := newLUClient(t)
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "stderr-output", errors.New("connection refused")
	})()

	_, err := lc.runLUEnvelope(context.Background(), "test_op", "sid1", "# script")
	if err == nil {
		t.Fatal("expected error from transport failure")
	}
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown kind for transport error, got: %v", err)
	}
}

func TestRunLUEnvelope_ContextCancelled(t *testing.T) {
	lc := newLUClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // immediately cancelled

	defer stubLURun(func(ctx context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", ctx.Err()
	})()

	_, err := lc.runLUEnvelope(ctx, "test_op", "sid1", "# script")
	if err == nil {
		t.Fatal("expected error from cancelled context")
	}
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown kind, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// runLUEnvelopeWithInput — stdin transport error + context cancel
// ---------------------------------------------------------------------------

func TestRunLUEnvelopeWithInput_TransportError(t *testing.T) {
	lc := newLUClient(t)
	defer stubLUInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return "", "", errors.New("stdin transport error")
	})()

	_, err := lc.runLUEnvelopeWithInput(context.Background(), "set_pw", "sid1", "# script", "password\n")
	if err == nil {
		t.Fatal("expected error from transport failure")
	}
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown kind, got: %v", err)
	}
}

func TestRunLUEnvelopeWithInput_ContextCancelled(t *testing.T) {
	lc := newLUClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	defer stubLUInput(func(ctx context.Context, _ *Client, _, _ string) (string, string, error) {
		return "", "", ctx.Err()
	})()

	_, err := lc.runLUEnvelopeWithInput(ctx, "set_pw", "sid1", "# script", "password\n")
	if err == nil {
		t.Fatal("expected error from cancelled context")
	}
	// Error message must NOT contain the plaintext password
	if strings.Contains(err.Error(), "password") {
		t.Errorf("error message must not contain plaintext password: %q", err.Error())
	}
}

// ---------------------------------------------------------------------------
// Create — happy path + EC-1 already_exists + password never in context
// ---------------------------------------------------------------------------

func TestLocalUserClient_Create_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLUInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	input := UserInput{
		Name:    "alice",
		Enabled: true,
	}
	us, err := lc.Create(context.Background(), input, "Sup3rS3cr3t!")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if us == nil {
		t.Fatal("Create() returned nil state")
	}
	if us.Name != "alice" {
		t.Errorf("Name = %q, want alice", us.Name)
	}
	if us.SID != "S-1-5-21-111-222-333-1001" {
		t.Errorf("SID = %q", us.SID)
	}
}

func TestLocalUserClient_Create_AlreadyExists(t *testing.T) {
	lc := newLUClient(t)

	defer stubLUInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return luErr(t, "already_exists", "user already exists"), "", nil
	})()

	_, err := lc.Create(context.Background(), UserInput{Name: "alice", Enabled: true}, "pass")
	if err == nil {
		t.Fatal("expected error for already_exists")
	}
	if !IsLocalUserError(err, LocalUserErrorAlreadyExists) {
		t.Errorf("expected already_exists, got: %v", err)
	}
}

func TestLocalUserClient_Create_PasswordNotInContext(t *testing.T) {
	lc := newLUClient(t)

	const secret = "T0pS3cr3t!Pass"
	defer stubLUInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		// The plaintext secret must never appear in the script body
		if strings.Contains(script, secret) {
			return "", "", errors.New("PASSWORD LEAKED INTO SCRIPT BODY")
		}
		return luErr(t, "password_policy", "does not meet complexity"), "", nil
	})()

	_, err := lc.Create(context.Background(), UserInput{Name: "u", Enabled: true}, secret)
	if err == nil {
		t.Fatal("expected password_policy error")
	}
	if !IsLocalUserError(err, LocalUserErrorPasswordPolicy) {
		t.Errorf("expected password_policy, got: %v", err)
	}
	// Error message and context must not contain the secret
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error must not contain plaintext password: %q", err.Error())
	}
}

func TestLocalUserClient_Create_WithAllOptions(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("svc", "S-1-5-21-1-2-3-1005")
	defer stubLUInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	input := UserInput{
		Name:                     "svc",
		FullName:                 "Service Account",
		Description:              "Test service",
		PasswordNeverExpires:     true,
		UserMayNotChangePassword: true,
		AccountNeverExpires:      true,
		Enabled:                  true,
	}
	us, err := lc.Create(context.Background(), input, "P@ssw0rd!")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if us.SID == "" {
		t.Error("SID must not be empty")
	}
}

func TestLocalUserClient_Create_WithAccountExpires(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("expiring", "S-1-5-21-1-2-3-1006")
	userData["AccountExpires"] = "2028-12-31T23:59:59Z"
	defer stubLUInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	input := UserInput{
		Name:                "expiring",
		AccountNeverExpires: false,
		AccountExpires:      "2028-12-31T23:59:59Z",
		Enabled:             true,
	}
	us, err := lc.Create(context.Background(), input, "P@ssw0rd!")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if us.AccountNeverExpires {
		t.Error("AccountNeverExpires should be false")
	}
}

// ---------------------------------------------------------------------------
// Read — happy path + EC-3 not_found + transport error
// ---------------------------------------------------------------------------

func TestLocalUserClient_Read_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	us, err := lc.Read(context.Background(), "S-1-5-21-111-222-333-1001")
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if us == nil {
		t.Fatal("Read() returned nil for existing user")
	}
	if us.Name != "alice" {
		t.Errorf("Name = %q, want alice", us.Name)
	}
}

func TestLocalUserClient_Read_NotFound_ReturnsNilNil(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "not_found", "user was not found"), "", nil
	})()

	us, err := lc.Read(context.Background(), "S-1-5-21-111-222-333-9999")
	if err != nil {
		t.Fatalf("Read() not_found must return nil error, got: %v", err)
	}
	if us != nil {
		t.Error("Read() not_found must return nil state (EC-3)")
	}
}

func TestLocalUserClient_Read_TransportError(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("connection refused")
	})()

	_, err := lc.Read(context.Background(), "S-1-5-21-111-222-333-1001")
	if err == nil {
		t.Fatal("expected error for transport failure")
	}
}

// ---------------------------------------------------------------------------
// Update — happy path + not_found + permission_denied
// ---------------------------------------------------------------------------

func TestLocalUserClient_Update_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	updated := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	updated["Description"] = "updated desc"
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, updated), "", nil
	})()

	us, err := lc.Update(context.Background(), "S-1-5-21-111-222-333-1001", UserInput{
		Name:        "alice",
		Description: "updated desc",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if us.Description != "updated desc" {
		t.Errorf("Description = %q", us.Description)
	}
}

func TestLocalUserClient_Update_AccountNeverExpires(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	_, err := lc.Update(context.Background(), "S-1-5-21-111-222-333-1001", UserInput{
		Name:                "alice",
		AccountNeverExpires: true,
		Enabled:             true,
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
}

func TestLocalUserClient_Update_WithAccountExpires(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	userData["AccountExpires"] = "2029-06-01T00:00:00Z"
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	_, err := lc.Update(context.Background(), "S-1-5-21-111-222-333-1001", UserInput{
		Name:                "alice",
		AccountNeverExpires: false,
		AccountExpires:      "2029-06-01T00:00:00Z",
		Enabled:             true,
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
}

func TestLocalUserClient_Update_NoExpiryChange(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	_, err := lc.Update(context.Background(), "S-1-5-21-111-222-333-1001", UserInput{
		Name:                "alice",
		AccountNeverExpires: false,
		AccountExpires:      "", // no change
		Enabled:             true,
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
}

func TestLocalUserClient_Update_PermissionDenied(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "permission_denied", "Access is denied"), "", nil
	})()

	_, err := lc.Update(context.Background(), "S-1-5-21-111-222-333-1001", UserInput{Name: "alice"})
	if err == nil {
		t.Fatal("expected error for permission_denied")
	}
	if !IsLocalUserError(err, LocalUserErrorPermission) {
		t.Errorf("expected permission_denied, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Rename — happy path + EC-5 rename_conflict
// ---------------------------------------------------------------------------

func TestLocalUserClient_Rename_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, map[string]any{"renamed": true}), "", nil
	})()

	err := lc.Rename(context.Background(), "S-1-5-21-111-222-333-1001", "alice-new")
	if err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
}

func TestLocalUserClient_Rename_Conflict(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "rename_conflict", "name is not unique"), "", nil
	})()

	err := lc.Rename(context.Background(), "S-1-5-21-111-222-333-1001", "existing-name")
	if err == nil {
		t.Fatal("expected error for rename_conflict")
	}
	if !IsLocalUserError(err, LocalUserErrorRenameConflict) {
		t.Errorf("expected rename_conflict, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// SetPassword — happy path + password_policy + plaintext guard
// ---------------------------------------------------------------------------

func TestLocalUserClient_SetPassword_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	defer stubLUInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return luOK(t, map[string]any{"password_set": true}), "", nil
	})()

	err := lc.SetPassword(context.Background(), "S-1-5-21-111-222-333-1001", "N3wP@ss!")
	if err != nil {
		t.Fatalf("SetPassword() error = %v", err)
	}
}

func TestLocalUserClient_SetPassword_PolicyViolation(t *testing.T) {
	lc := newLUClient(t)

	defer stubLUInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return luErr(t, "password_policy", "does not meet the minimum length"), "", nil
	})()

	err := lc.SetPassword(context.Background(), "S-1-5-21-111-222-333-1001", "short")
	if err == nil {
		t.Fatal("expected password_policy error")
	}
	if !IsLocalUserError(err, LocalUserErrorPasswordPolicy) {
		t.Errorf("expected password_policy, got: %v", err)
	}
}

func TestLocalUserClient_SetPassword_PlaintextNotInScript(t *testing.T) {
	lc := newLUClient(t)

	const secret = "S3cr3tPl@ntext!"
	defer stubLUInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		if strings.Contains(script, secret) {
			return "", "", errors.New("PASSWORD LEAKED INTO SCRIPT BODY")
		}
		// Check that the secret is in stdin but not the script
		if !strings.Contains(stdin, secret) {
			return "", "", errors.New("PASSWORD NOT IN STDIN")
		}
		return luOK(t, map[string]any{"password_set": true}), "", nil
	})()

	err := lc.SetPassword(context.Background(), "S-1-5-21-111-222-333-1001", secret)
	if err != nil {
		t.Fatalf("SetPassword() error = %v", err)
	}
}

// ---------------------------------------------------------------------------
// Enable / Disable
// ---------------------------------------------------------------------------

func TestLocalUserClient_Enable_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, map[string]any{"enabled": true}), "", nil
	})()

	if err := lc.Enable(context.Background(), "S-1-5-21-111-222-333-1001"); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
}

func TestLocalUserClient_Disable_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, map[string]any{"disabled": true}), "", nil
	})()

	if err := lc.Disable(context.Background(), "S-1-5-21-111-222-333-1001", false); err != nil {
		t.Fatalf("Disable() error = %v", err)
	}
}

func TestLocalUserClient_Enable_PermissionDenied(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "permission_denied", "Access is denied"), "", nil
	})()

	err := lc.Enable(context.Background(), "S-1-5-21-111-222-333-1001")
	if !IsLocalUserError(err, LocalUserErrorPermission) {
		t.Errorf("expected permission_denied, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Delete — happy path + EC-2 builtin RID guard + already-absent + invalid_name
// ---------------------------------------------------------------------------

func TestLocalUserClient_Delete_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, map[string]any{"deleted": true}), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-1001", false)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
}

func TestLocalUserClient_Delete_AlreadyAbsent(t *testing.T) {
	lc := newLUClient(t)

	// When not_found during delete, the script emits Emit-OK already_absent
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, map[string]any{"deleted": true, "note": "already_absent"}), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-9999", false)
	if err != nil {
		t.Fatalf("Delete already-absent must succeed, got: %v", err)
	}
}

func TestLocalUserClient_Delete_Builtin_RID500(t *testing.T) {
	lc := newLUClient(t)

	// Stub Read called inside Delete for built-in guard name resolution
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		userData := fakeUserData("Administrator", "S-1-5-21-111-222-333-500")
		return luOK(t, userData), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-500", false)
	if err == nil {
		t.Fatal("expected error for built-in RID 500")
	}
	if !IsLocalUserError(err, LocalUserErrorBuiltinAccount) {
		t.Errorf("expected builtin_account, got: %v", err)
	}
	// Error message must contain the SID and RID
	msg := err.Error()
	if !strings.Contains(msg, "500") {
		t.Errorf("error message missing RID: %q", msg)
	}
}

func TestLocalUserClient_Delete_Builtin_RID501(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, fakeUserData("Guest", "S-1-5-21-111-222-333-501")), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-501", false)
	if !IsLocalUserError(err, LocalUserErrorBuiltinAccount) {
		t.Errorf("expected builtin_account for RID 501, got: %v", err)
	}
}

func TestLocalUserClient_Delete_Builtin_RID503(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, fakeUserData("DefaultAccount", "S-1-5-21-111-222-333-503")), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-503", false)
	if !IsLocalUserError(err, LocalUserErrorBuiltinAccount) {
		t.Errorf("expected builtin_account for RID 503, got: %v", err)
	}
}

func TestLocalUserClient_Delete_Builtin_RID504(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, fakeUserData("WDAGUtilityAccount", "S-1-5-21-111-222-333-504")), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-504", false)
	if !IsLocalUserError(err, LocalUserErrorBuiltinAccount) {
		t.Errorf("expected builtin_account for RID 504, got: %v", err)
	}
}

func TestLocalUserClient_Delete_NonBuiltinRID_Proceeds(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, map[string]any{"deleted": true}), "", nil
	})()

	// RID 1001 is not a built-in account
	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-1001", false)
	if err != nil {
		t.Fatalf("Delete non-builtin must succeed, got: %v", err)
	}
}

func TestLocalUserClient_Delete_InvalidName(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "invalid_name", "invalid.*name"), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-1099", false)
	if !IsLocalUserError(err, LocalUserErrorInvalidName) {
		t.Errorf("expected invalid_name, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// ImportByName / ImportBySID
// ---------------------------------------------------------------------------

func TestLocalUserClient_ImportByName_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	us, err := lc.ImportByName(context.Background(), "alice")
	if err != nil {
		t.Fatalf("ImportByName() error = %v", err)
	}
	if us.SID != "S-1-5-21-111-222-333-1001" {
		t.Errorf("SID = %q", us.SID)
	}
}

func TestLocalUserClient_ImportByName_NotFound(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "not_found", "user was not found"), "", nil
	})()

	_, err := lc.ImportByName(context.Background(), "ghost")
	if err == nil {
		t.Fatal("expected not_found error")
	}
	if !IsLocalUserError(err, LocalUserErrorNotFound) {
		t.Errorf("expected not_found, got: %v", err)
	}
}

func TestLocalUserClient_ImportBySID_HappyPath(t *testing.T) {
	lc := newLUClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luOK(t, userData), "", nil
	})()

	us, err := lc.ImportBySID(context.Background(), "S-1-5-21-111-222-333-1001")
	if err != nil {
		t.Fatalf("ImportBySID() error = %v", err)
	}
	if us.Name != "alice" {
		t.Errorf("Name = %q, want alice", us.Name)
	}
}

func TestLocalUserClient_ImportBySID_NotFound(t *testing.T) {
	lc := newLUClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "not_found", "SID was not found"), "", nil
	})()

	_, err := lc.ImportBySID(context.Background(), "S-1-5-21-999-999-999-9999")
	if !IsLocalUserError(err, LocalUserErrorNotFound) {
		t.Errorf("expected not_found, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// ResolveLocalUserSID helper (local_user_helpers.go)
// ---------------------------------------------------------------------------

func TestResolveLocalUserSID_BySID(t *testing.T) {
	c := newLUTestClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLURun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		// The script must use -SID when input starts with "S-"
		if !strings.Contains(script, "-SID") {
			return "", "", errors.New("expected -SID param")
		}
		return luOK(t, userData), "", nil
	})()

	us, err := ResolveLocalUserSID(context.Background(), c, "S-1-5-21-111-222-333-1001")
	if err != nil {
		t.Fatalf("ResolveLocalUserSID by SID error = %v", err)
	}
	if us.SID != "S-1-5-21-111-222-333-1001" {
		t.Errorf("SID = %q", us.SID)
	}
}

func TestResolveLocalUserSID_ByName(t *testing.T) {
	c := newLUTestClient(t)

	userData := fakeUserData("alice", "S-1-5-21-111-222-333-1001")
	defer stubLURun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		// The script must use -Name when input does not start with "S-"
		if !strings.Contains(script, "-Name") {
			return "", "", errors.New("expected -Name param")
		}
		return luOK(t, userData), "", nil
	})()

	us, err := ResolveLocalUserSID(context.Background(), c, "alice")
	if err != nil {
		t.Fatalf("ResolveLocalUserSID by name error = %v", err)
	}
	if us.Name != "alice" {
		t.Errorf("Name = %q", us.Name)
	}
}

func TestResolveLocalUserSID_NotFound(t *testing.T) {
	c := newLUTestClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "not_found", "user was not found"), "", nil
	})()

	_, err := ResolveLocalUserSID(context.Background(), c, "ghost")
	if !IsLocalUserError(err, LocalUserErrorNotFound) {
		t.Errorf("expected not_found, got: %v", err)
	}
}

func TestResolveLocalUserSID_TransportError(t *testing.T) {
	c := newLUTestClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("network unreachable")
	})()

	_, err := ResolveLocalUserSID(context.Background(), c, "alice")
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown, got: %v", err)
	}
}

func TestResolveLocalUserSID_ContextCancelled(t *testing.T) {
	c := newLUTestClient(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	defer stubLURun(func(ctx context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", ctx.Err()
	})()

	_, err := ResolveLocalUserSID(ctx, c, "alice")
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown for cancelled context, got: %v", err)
	}
}

func TestResolveLocalUserSID_NoJSON(t *testing.T) {
	c := newLUTestClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "no json output here\n", "", nil
	})()

	_, err := ResolveLocalUserSID(context.Background(), c, "alice")
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown for no-JSON output, got: %v", err)
	}
}

func TestResolveLocalUserSID_InvalidJSON(t *testing.T) {
	c := newLUTestClient(t)

	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "{broken json\n", "", nil
	})()

	_, err := ResolveLocalUserSID(context.Background(), c, "alice")
	if !IsLocalUserError(err, LocalUserErrorUnknown) {
		t.Errorf("expected unknown for invalid JSON, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// password_never_expires — read-side derivation (root cause of the repeated
// "was cty.True, but now cty.False" acceptance failures)
// ---------------------------------------------------------------------------

// TestLUPsHeader_PasswordNeverExpires_NotReadFromProperty guards the root
// cause: the LocalUser object returned by Get-LocalUser has no
// PasswordNeverExpires property, so reading it off the object always yields
// $null (serialised as false). The flag must be derived from the
// ADS_UF_DONT_EXPIRE_PASSWD bit instead.
func TestLUPsHeader_PasswordNeverExpires_NotReadFromProperty(t *testing.T) {
	if strings.Contains(luPsHeader, "$User.PasswordNeverExpires") {
		t.Error("Get-UserData must not read $User.PasswordNeverExpires: the property does not exist on LocalUser and always evaluates to $null")
	}
	if !strings.Contains(luPsHeader, "function Get-PasswordNeverExpires") {
		t.Error("luPsHeader must define Get-PasswordNeverExpires")
	}
	if !strings.Contains(luPsHeader, "0x10000") {
		t.Error("Get-PasswordNeverExpires must test the ADS_UF_DONT_EXPIRE_PASSWD (0x10000) UserFlags bit")
	}
	if !strings.Contains(luPsHeader, "$null -eq $User.PasswordExpires") {
		t.Error("Get-PasswordNeverExpires must fall back to the PasswordExpires null check")
	}
	if !strings.Contains(luPsHeader, "PasswordNeverExpires  = (Get-PasswordNeverExpires $User)") {
		t.Error("Get-UserData must populate PasswordNeverExpires via Get-PasswordNeverExpires")
	}
}

// TestLocalUserClient_Create_SingleNewLocalUserCall asserts the account is
// created in its final shape by one New-LocalUser invocation: no follow-up
// Set-LocalUser or Disable-LocalUser calls, which earlier revisions added
// while chasing the read-side defect above.
func TestLocalUserClient_Create_SingleNewLocalUserCall(t *testing.T) {
	lc := newLUClient(t)

	var script string
	defer stubLUInput(func(_ context.Context, _ *Client, s, _ string) (string, string, error) {
		script = s
		return luOK(t, fakeUserData("svc", "S-1-5-21-1-2-3-1007")), "", nil
	})()

	input := UserInput{
		Name:                     "svc",
		PasswordNeverExpires:     true,
		UserMayNotChangePassword: true,
		Enabled:                  false,
	}
	if _, err := lc.Create(context.Background(), input, "P@ssw0rd!"); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if strings.Contains(script, "Set-LocalUser") {
		t.Error("Create must not issue a follow-up Set-LocalUser call")
	}
	if strings.Contains(script, "Disable-LocalUser") {
		t.Error("Create must disable via New-LocalUser -Disabled, not a follow-up Disable-LocalUser call")
	}
	for _, want := range []string{
		"$params['PasswordNeverExpires'] = $true",
		"$params['UserMayNotChangePassword'] = $true",
		"$params['Disabled'] = $true",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("Create script missing %q", want)
		}
	}
}

// TestLocalUserClient_Create_EnabledOmitsDisabled checks the -Disabled switch
// is only splatted in when the account should be disabled.
func TestLocalUserClient_Create_EnabledOmitsDisabled(t *testing.T) {
	lc := newLUClient(t)

	var script string
	defer stubLUInput(func(_ context.Context, _ *Client, s, _ string) (string, string, error) {
		script = s
		return luOK(t, fakeUserData("svc", "S-1-5-21-1-2-3-1008")), "", nil
	})()

	if _, err := lc.Create(context.Background(), UserInput{Name: "svc", Enabled: true}, "P@ssw0rd!"); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if strings.Contains(script, "Disabled") {
		t.Error("Create must not set -Disabled for an enabled account")
	}
}

// TestLocalUserClient_Update_SingleSetLocalUserCall asserts the flags travel
// in the same splatted Set-LocalUser invocation as the other scalars, and
// that Update no longer pays for an extra SSH round-trip to re-read state.
func TestLocalUserClient_Update_SingleSetLocalUserCall(t *testing.T) {
	lc := newLUClient(t)

	var scripts []string
	defer stubLURun(func(_ context.Context, _ *Client, s string) (string, string, error) {
		scripts = append(scripts, s)
		return luOK(t, fakeUserData("alice", "S-1-5-21-111-222-333-1001")), "", nil
	})()

	_, err := lc.Update(context.Background(), "S-1-5-21-111-222-333-1001", UserInput{
		Name:                     "alice",
		PasswordNeverExpires:     true,
		UserMayNotChangePassword: true,
		Enabled:                  true,
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}

	if len(scripts) != 1 {
		t.Fatalf("Update issued %d PowerShell calls, want 1 (no follow-up Read)", len(scripts))
	}
	script := scripts[0]
	if n := strings.Count(script, "Set-LocalUser"); n != 1 {
		t.Errorf("Set-LocalUser appears %d times, want 1", n)
	}
	for _, want := range []string{
		"PasswordNeverExpires = $true",
		"UserMayChangePassword = $false",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("Update script missing %q", want)
		}
	}
	if strings.Contains(script, "UserMayNotChangePassword") {
		t.Error("Set-LocalUser has no -UserMayNotChangePassword parameter")
	}
}

// -----------------------------------------------------------------------------
// Pre-flight error must not interpolate raw user input (issue #167)
// -----------------------------------------------------------------------------

// User names may legally contain $ and backticks, which PowerShell expands
// inside double-quoted strings. The already_exists message must reference
// the runtime $existing identity instead of the Go-side input.
func TestLocalUserClient_Create_AlreadyExists_NoRawInterpolation(t *testing.T) {
	lc := newLUClient(t)

	var script string
	defer stubLUInput(func(_ context.Context, _ *Client, s, _ string) (string, string, error) {
		script = s
		return luErr(t, "already_exists", "exists"), "", nil
	})()

	_, _ = lc.Create(context.Background(), UserInput{Name: `svc$test`, Enabled: true}, "pass")

	if !strings.Contains(script, "$existing.Name") {
		t.Errorf("already_exists message must use the runtime $existing.Name, got:\n%s", script)
	}
	if strings.Contains(script, "local user 'svc$test'") {
		t.Errorf("script must not interpolate the raw input name into a double-quoted message, got:\n%s", script)
	}
}

// -----------------------------------------------------------------------------
// Domain-controller guard on every operation (issue #546)
// -----------------------------------------------------------------------------

// TestLocalUserDCGuard_AllOperations pins both halves of the #546 contract
// for windows_local_user: every script body (CRUD, password, enable/disable,
// import and inventory List) carries the DC guard exactly once, before the
// module guard / first mutation marker, and a stubbed
// unsupported_on_domain_controller envelope surfaces as
// ErrLocalUserUnsupportedOnDC from every operation.
func TestLocalUserDCGuard_AllOperations(t *testing.T) {
	const sid = "S-1-5-21-111-222-333-1001"
	cases := []struct {
		name     string
		marker   string // first module-guard/mutation marker the guard must precede
		useInput bool   // Create/SetPassword ride runPSInput, the rest runPowerShell
		call     func(lc *LocalUserClientImpl) error
	}{
		{"Create", "Get-Command New-LocalUser", true, func(lc *LocalUserClientImpl) error {
			_, err := lc.Create(context.Background(), UserInput{Name: "svc", Enabled: true}, "P@ssw0rd!")
			return err
		}},
		{"Read", "Get-LocalUser -SID", false, func(lc *LocalUserClientImpl) error {
			_, err := lc.Read(context.Background(), sid)
			return err
		}},
		{"Update", "Set-LocalUser @params", false, func(lc *LocalUserClientImpl) error {
			_, err := lc.Update(context.Background(), sid, UserInput{Name: "alice", Enabled: true})
			return err
		}},
		{"Rename", "Rename-LocalUser -SID", false, func(lc *LocalUserClientImpl) error {
			return lc.Rename(context.Background(), sid, "alice-new")
		}},
		{"SetPassword", "[Console]::In.ReadLine()", true, func(lc *LocalUserClientImpl) error {
			return lc.SetPassword(context.Background(), sid, "P@ssw0rd!")
		}},
		{"Enable", "Enable-LocalUser -SID", false, func(lc *LocalUserClientImpl) error {
			return lc.Enable(context.Background(), sid)
		}},
		{"Disable", "Disable-LocalUser -SID", false, func(lc *LocalUserClientImpl) error {
			return lc.Disable(context.Background(), sid, false)
		}},
		{"Delete", "Remove-LocalUser -SID", false, func(lc *LocalUserClientImpl) error {
			return lc.Delete(context.Background(), sid, false)
		}},
		{"ImportByName", "Get-LocalUser -Name", false, func(lc *LocalUserClientImpl) error {
			_, err := lc.ImportByName(context.Background(), "alice")
			return err
		}},
		{"ImportBySID", "Get-LocalUser -SID", false, func(lc *LocalUserClientImpl) error {
			_, err := lc.ImportBySID(context.Background(), sid)
			return err
		}},
		{"List", "Get-Command Get-LocalUser", false, func(lc *LocalUserClientImpl) error {
			_, err := lc.List(context.Background(), LocalUserFilter{IncludeBuiltin: true})
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lc := newLUClient(t)
			var script string
			if tc.useInput {
				defer stubLUInput(func(_ context.Context, _ *Client, s, _ string) (string, string, error) {
					script = s
					return luErr(t, "unsupported_on_domain_controller", "not supported on a domain controller"), "", nil
				})()
			} else {
				defer stubLURun(func(_ context.Context, _ *Client, s string) (string, string, error) {
					script = s
					return luErr(t, "unsupported_on_domain_controller", "not supported on a domain controller"), "", nil
				})()
			}

			err := tc.call(lc)
			if err == nil {
				t.Fatal("expected unsupported_on_domain_controller error")
			}
			if !errors.Is(err, ErrLocalUserUnsupportedOnDC) {
				t.Errorf("errors.Is(err, ErrLocalUserUnsupportedOnDC) = false: %v", err)
			}
			if !IsLocalUserError(err, LocalUserErrorUnsupportedOnDC) {
				t.Errorf("error kind = %v, want unsupported_on_domain_controller", err)
			}

			if script == "" {
				t.Fatal("no script captured")
			}
			for _, want := range []string{
				"Get-CimInstance Win32_ComputerSystem",
				"$domainRole -ge 4",
				"unsupported_on_domain_controller",
				"domain_role",
				"step = 'dc_guard'",
			} {
				if !strings.Contains(script, want) {
					t.Errorf("%s script missing DC guard fragment %q", tc.name, want)
				}
			}
			if n := strings.Count(script, "if ($domainRole -ge 4)"); n != 1 {
				t.Errorf("%s script has %d DC guards, want exactly 1 (no double-run)", tc.name, n)
			}
			if n := strings.Count(script, "unsupported_on_domain_controller"); n != 1 {
				t.Errorf("%s script emits unsupported_on_domain_controller %d times, want exactly 1", tc.name, n)
			}
			guardIdx := strings.Index(script, "unsupported_on_domain_controller")
			markerIdx := strings.Index(script, tc.marker)
			if markerIdx < 0 {
				t.Fatalf("%s script missing marker %q", tc.name, tc.marker)
			}
			if guardIdx >= markerIdx {
				t.Errorf("%s: DC guard (%d) must precede %q (%d)", tc.name, guardIdx, tc.marker, markerIdx)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Last-administrator guard (#645) — script rendering + kind mapping
// ---------------------------------------------------------------------------

// TestLocalUserClient_DisableDelete_LastAdminGuardPrecedesMutation pins C1:
// the default (opt-out unset) Disable and Delete scripts carry the
// last-administrator guard INSIDE the same script, strictly before the
// mutating cmdlet, enumerating Administrators (S-1-5-32-544) and resolving
// members via Get-LocalUser.
func TestLocalUserClient_DisableDelete_LastAdminGuardPrecedesMutation(t *testing.T) {
	cases := []struct {
		name     string
		mutation string
		call     func(lc *LocalUserClientImpl, sid string, unsafe bool) error
	}{
		{"Disable", "Disable-LocalUser -SID", func(lc *LocalUserClientImpl, sid string, unsafe bool) error {
			return lc.Disable(context.Background(), sid, unsafe)
		}},
		{"Delete", "Remove-LocalUser -SID", func(lc *LocalUserClientImpl, sid string, unsafe bool) error {
			return lc.Delete(context.Background(), sid, unsafe)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lc := newLUClient(t)
			var script string
			defer stubLURun(func(_ context.Context, _ *Client, s string) (string, string, error) {
				script = s
				return luOK(t, map[string]any{"ok": true}), "", nil
			})()

			if err := tc.call(lc, "S-1-5-21-111-222-333-1001", false); err != nil {
				t.Fatalf("%s() error = %v", tc.name, err)
			}
			for _, want := range []string{
				"$__laTargetSID =",
				"Get-LocalGroupMember -SID $__laAdminSID",
				"'S-1-5-32-544'",
				"Get-LocalUser -SID $__laMSID",
				"sole remaining enabled local administrator",
				"step = 'last_admin_guard'",
				"unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply",
			} {
				if !strings.Contains(script, want) {
					t.Errorf("%s script missing last-admin guard fragment %q", tc.name, want)
				}
			}
			guardIdx := strings.Index(script, "$__laTargetSID =")
			mutIdx := strings.Index(script, tc.mutation)
			if guardIdx < 0 || mutIdx < 0 {
				t.Fatalf("%s script missing guard (%d) or mutation (%d)", tc.name, guardIdx, mutIdx)
			}
			if guardIdx >= mutIdx {
				t.Errorf("%s: guard (%d) must precede %q (%d) in the same script", tc.name, guardIdx, tc.mutation, mutIdx)
			}
		})
	}
}

// TestLocalUserClient_DisableDelete_UnsafeAllowOmitsGuard pins C2 at the
// rendering layer: with the opt-out set, no guard fragment is shipped and
// the mutation is emitted unconditionally.
func TestLocalUserClient_DisableDelete_UnsafeAllowOmitsGuard(t *testing.T) {
	cases := []struct {
		name     string
		mutation string
		call     func(lc *LocalUserClientImpl, sid string, unsafe bool) error
	}{
		{"Disable", "Disable-LocalUser -SID", func(lc *LocalUserClientImpl, sid string, unsafe bool) error {
			return lc.Disable(context.Background(), sid, unsafe)
		}},
		{"Delete", "Remove-LocalUser -SID", func(lc *LocalUserClientImpl, sid string, unsafe bool) error {
			return lc.Delete(context.Background(), sid, unsafe)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lc := newLUClient(t)
			var script string
			defer stubLURun(func(_ context.Context, _ *Client, s string) (string, string, error) {
				script = s
				return luOK(t, map[string]any{"ok": true}), "", nil
			})()

			if err := tc.call(lc, "S-1-5-21-111-222-333-1001", true); err != nil {
				t.Fatalf("%s(unsafe=true) error = %v", tc.name, err)
			}
			if strings.Contains(script, "$__laTargetSID") || strings.Contains(script, "last_admin_guard") {
				t.Errorf("%s script must ship no guard fragment when unsafe_allow_last_admin_removal is set", tc.name)
			}
			if !strings.Contains(script, tc.mutation) {
				t.Errorf("%s script missing mutation %q", tc.name, tc.mutation)
			}
		})
	}
}

// TestLocalUserClient_Disable_RID500GuardedNotRefused pins the C3 rendering
// contract: Disable of the built-in Administrator (RID 500) carries the
// last-administrator guard (refused only while it is the sole enabled
// local administrator, per the documented rule) instead of Delete's
// unconditional built-in refusal.
func TestLocalUserClient_Disable_RID500GuardedNotRefused(t *testing.T) {
	lc := newLUClient(t)
	var script string
	defer stubLURun(func(_ context.Context, _ *Client, s string) (string, string, error) {
		script = s
		return luOK(t, map[string]any{"disabled": true}), "", nil
	})()

	if err := lc.Disable(context.Background(), "S-1-5-21-111-222-333-500", false); err != nil {
		t.Fatalf("Disable(RID 500) error = %v", err)
	}
	if !strings.Contains(script, "$__laTargetSID =") {
		t.Error("Disable(RID 500) script must carry the last-admin guard")
	}
	if strings.Contains(script, "builtin_account") {
		t.Error("Disable must not carry Delete's builtin_account refusal")
	}
	guardIdx := strings.Index(script, "$__laTargetSID =")
	mutIdx := strings.Index(script, "Disable-LocalUser -SID")
	if guardIdx < 0 || mutIdx < 0 || guardIdx >= mutIdx {
		t.Errorf("guard (%d) must precede Disable-LocalUser (%d)", guardIdx, mutIdx)
	}
}

// TestLocalUserClient_Delete_UnsafeAllowDoesNotBypassBuiltinRID pins the
// documented choice: the opt-out lifts only the last-administrator guard,
// never the EC-2 built-in RID refusal.
func TestLocalUserClient_Delete_UnsafeAllowDoesNotBypassBuiltinRID(t *testing.T) {
	lc := newLUClient(t)
	var scripts []string
	defer stubLURun(func(_ context.Context, _ *Client, s string) (string, string, error) {
		scripts = append(scripts, s)
		return luOK(t, fakeUserData("Administrator", "S-1-5-21-111-222-333-500")), "", nil
	})()

	err := lc.Delete(context.Background(), "S-1-5-21-111-222-333-500", true)
	if !IsLocalUserError(err, LocalUserErrorBuiltinAccount) {
		t.Fatalf("expected builtin_account even with opt-out, got: %v", err)
	}
	for _, s := range scripts {
		if strings.Contains(s, "Remove-LocalUser") {
			t.Error("Remove-LocalUser must never be emitted for RID 500")
		}
	}
}

// TestLocalUserClient_LastAdministratorKindMapping pins C5's kind plumbing:
// the emitted last_administrator kind maps to the typed error + sentinel.
func TestLocalUserClient_LastAdministratorKindMapping(t *testing.T) {
	if got := mapLUKind("last_administrator"); got != LocalUserErrorLastAdministrator {
		t.Errorf("mapLUKind(last_administrator) = %q, want %q", got, LocalUserErrorLastAdministrator)
	}
	lc := newLUClient(t)
	defer stubLURun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return luErr(t, "last_administrator",
			"refusing to disable local user 'alice' (SID: S-1-5-21-111-222-333-1001): it is the sole remaining enabled local administrator of the Administrators group (S-1-5-32-544). Set unsafe_allow_last_admin_removal = true to proceed anyway."), "", nil
	})()

	err := lc.Disable(context.Background(), "S-1-5-21-111-222-333-1001", false)
	if !IsLocalUserError(err, LocalUserErrorLastAdministrator) {
		t.Fatalf("expected last_administrator, got: %v", err)
	}
	if !errors.Is(err, ErrLocalUserLastAdministrator) {
		t.Errorf("errors.Is(err, ErrLocalUserLastAdministrator) = false: %v", err)
	}
	for _, want := range []string{"alice", "S-1-5-21-111-222-333-1001", "Administrators", "S-1-5-32-544", "unsafe_allow_last_admin_removal"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("last_administrator diagnostic missing %q: %q", want, err.Error())
		}
	}
}

// ---------------------------------------------------------------------------
// Last-administrator guard (#645) — pwsh-executable behavioural proof
//
// The substring pins above prove the guard text is shipped before each
// mutation; they cannot prove the counting rule the fragment implements.
// The test below closes that gap: it captures the guard fragment verbatim
// from the script each real client operation ships (Disable / Delete /
// Remove with the opt-out unset), stubs Get-LocalGroupMember and
// Get-LocalUser with host-shaped fixtures, and executes the production
// fragment under a local pwsh. A mutation sentinel placed immediately
// after the fragment proves control flow: refused cases never reach it,
// proceeding cases always do. Skips honestly without pwsh (precedent:
// firewall_profile executable tests; CI runners ship pwsh).
// ---------------------------------------------------------------------------

type la645MemberFixture struct {
	sid         string
	name        string
	source      string
	objectClass string
}

type la645UserFixture struct {
	sid     string
	name    string
	enabled bool
}

type la645Case struct {
	name                 string
	op                   string // disable | delete | remove
	targetSID            string
	members              []la645MemberFixture
	users                []la645UserFixture
	userThrows           map[string]string
	userThrowsFromCall   map[string]int // SID -> 1-based Get-LocalUser call number from which userThrows fires (LU in-loop pin: pre-check is call 1)
	enumThrow            string
	wantMutated          bool
	wantKind             string
	wantReason           string
	checkEnabled         bool
	wantEnabled          string
	checkUnresolved      bool
	wantUnresolved       string
	wantMsg              []string
	wantCtx              map[string]string
	wantUnresolvedList   []string
	wantUnresolvedAbsent []string
}

// la645CaptureFragment runs one real client operation against the stubbed
// transport with the opt-out unset and extracts the shipped guard fragment
// (from its header comment up to the mutation try block).
func la645CaptureFragment(t *testing.T, op, sid string) string {
	t.Helper()
	var script string
	switch op {
	case "disable", "delete":
		lc := newLUClient(t)
		restore := stubLURun(func(_ context.Context, _ *Client, s string) (string, string, error) {
			script = s
			return luOK(t, map[string]any{"ok": true}), "", nil
		})
		var err error
		if op == "disable" {
			err = lc.Disable(context.Background(), sid, false)
		} else {
			err = lc.Delete(context.Background(), sid, false)
		}
		restore()
		if err != nil {
			t.Fatalf("%s(%s) capture run: %v", op, sid, err)
		}
	case "remove":
		mc := lgmNewClient(t)
		restore := stubLGRun(func(_ context.Context, _ *Client, s string) (string, string, error) {
			script = s
			return lgOK(t, map[string]any{"removed": true}), "", nil
		})
		err := mc.Remove(context.Background(), administratorsGroupSID, sid, false)
		restore()
		if err != nil {
			t.Fatalf("remove(%s) capture run: %v", sid, err)
		}
	default:
		t.Fatalf("unknown op %q", op)
	}
	start := strings.Index(script, "# Last-administrator guard")
	if start < 0 {
		t.Fatalf("%s script carries no last-administrator guard fragment", op)
	}
	// Terminate at the mutation try block specifically: the fragment
	// itself contains inner "try {" blocks (enumeration, per-member
	// lookup) that a naive marker would truncate at.
	mutationMarker := map[string]string{
		"disable": "\ntry {\n    Disable-LocalUser",
		"delete":  "\ntry {\n    Remove-LocalUser",
		"remove":  "\ntry {\n    Remove-LocalGroupMember",
	}[op]
	rel := strings.Index(script[start:], mutationMarker)
	if rel < 0 {
		t.Fatalf("%s guard fragment not terminated by its mutation try block", op)
	}
	fragment := script[start : start+rel]
	// Sanity-guard the extraction itself: a truncated fragment would let
	// the mutation sentinel pass vacuously in the proceed cases.
	if n := strings.Count(fragment, "Emit-Err 'last_administrator'"); n < 2 {
		t.Fatalf("%s extracted fragment looks truncated (%d Emit-Err sites, want >= 2):\n%s", op, n, fragment)
	}
	if !strings.Contains(fragment, "$__laRemaining") {
		t.Fatalf("%s extracted fragment lacks the remaining-count core:\n%s", op, fragment)
	}
	return fragment
}

// la645FixturePS renders the stubbed host state (Administrators members,
// local users, per-SID lookup failures, enumeration failure) as PowerShell
// assignments consumed by the Get-LocalGroupMember / Get-LocalUser stubs.
func la645FixturePS(tc la645Case) string {
	var b strings.Builder
	b.WriteString("$global:LaMembers = @(")
	for i, m := range tc.members {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "[pscustomobject]@{ SID = [pscustomobject]@{ Value = %s }; Name = %s; PrincipalSource = %s; ObjectClass = %s }",
			psQuote(m.sid), psQuote(m.name), psQuote(m.source), psQuote(m.objectClass))
	}
	b.WriteString(")\n$global:LaUsers = @{")
	for _, u := range tc.users {
		enabled := "$false"
		if u.enabled {
			enabled = "$true"
		}
		fmt.Fprintf(&b, " %s = [pscustomobject]@{ Name = %s; Enabled = %s };",
			psQuote(u.sid), psQuote(u.name), enabled)
	}
	b.WriteString(" }\n$global:LaUserThrow = @{")
	throwSIDs := make([]string, 0, len(tc.userThrows))
	for sid := range tc.userThrows {
		throwSIDs = append(throwSIDs, sid)
	}
	sort.Strings(throwSIDs)
	for _, sid := range throwSIDs {
		fmt.Fprintf(&b, " %s = %s;", psQuote(sid), psQuote(tc.userThrows[sid]))
	}
	b.WriteString(" }\n$global:LaUserThrowFromCall = @{")
	fromCallSIDs := make([]string, 0, len(tc.userThrowsFromCall))
	for sid := range tc.userThrowsFromCall {
		fromCallSIDs = append(fromCallSIDs, sid)
	}
	sort.Strings(fromCallSIDs)
	for _, sid := range fromCallSIDs {
		fmt.Fprintf(&b, " %s = %d;", psQuote(sid), tc.userThrowsFromCall[sid])
	}
	b.WriteString(" }\n")
	fmt.Fprintf(&b, "$global:LaEnumThrow = %s\n", psQuote(tc.enumThrow))
	return b.String()
}

// la645RunCase executes one captured fragment plus the mutation sentinel
// under pwsh and returns the RESULT key/value lines the harness prints
// after the (possibly early-returned) guard invocation.
func la645RunCase(t *testing.T, pwshPath, fragment string, tc la645Case) map[string]string {
	t.Helper()
	script := `$ErrorActionPreference = 'Stop'
$global:LaEmitKind = ''
$global:LaEmitMsg = ''
$global:LaEmitCtx = @{}
$global:LaMutated = $false
$global:LaUserCallCount = @{}
function Emit-Err { param([string]$Kind, [string]$Message, [hashtable]$Context) $global:LaEmitKind = $Kind; $global:LaEmitMsg = $Message; $global:LaEmitCtx = $Context }
` + la645FixturePS(tc) + `
function Get-LocalGroupMember { [CmdletBinding()] param([string]$SID)
  if ($global:LaEnumThrow -ne '') { throw $global:LaEnumThrow }
  return $global:LaMembers
}
function Get-LocalUser { [CmdletBinding()] param([string]$SID)
  $call = 1
  if ($global:LaUserCallCount.ContainsKey($SID)) { $call = $global:LaUserCallCount[$SID] + 1 }
  $global:LaUserCallCount[$SID] = $call
  if ($global:LaUserThrow.ContainsKey($SID)) {
    if ($global:LaUserThrowFromCall.ContainsKey($SID)) {
      if ($call -ge $global:LaUserThrowFromCall[$SID]) { throw [string]$global:LaUserThrow[$SID] }
    } else { throw [string]$global:LaUserThrow[$SID] }
  }
  if ($global:LaUsers.ContainsKey($SID)) { return $global:LaUsers[$SID] }
  throw ("User '" + $SID + "' was not found.")
}
& {
` + fragment + `
$global:LaMutated = $true
}
function Get-LaCtx([string]$Key) { if ($global:LaEmitCtx.ContainsKey($Key)) { return [string]$global:LaEmitCtx[$Key] } return '' }
Write-Output ('kind=' + $global:LaEmitKind)
Write-Output ('mutated=' + $global:LaMutated)
Write-Output ('reason=' + (Get-LaCtx 'reason'))
Write-Output ('group_sid=' + (Get-LaCtx 'group_sid'))
Write-Output ('group_name=' + (Get-LaCtx 'group_name'))
Write-Output ('enabled=' + (Get-LaCtx 'enabled_administrator_count'))
Write-Output ('unresolved=' + (Get-LaCtx 'unresolved_member_count'))
Write-Output ('unresolved_list=' + (Get-LaCtx 'unresolved_members'))
Write-Output ('ctx_sid=' + (Get-LaCtx 'sid'))
Write-Output ('ctx_name=' + (Get-LaCtx 'name'))
Write-Output ('ctx_member_sid=' + (Get-LaCtx 'member_sid'))
Write-Output ('ctx_member_name=' + (Get-LaCtx 'member_name'))
Write-Output ('msg=' + $global:LaEmitMsg)
`
	dir := t.TempDir()
	path := filepath.Join(dir, "harness.ps1")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatalf("write harness: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, pwshPath, "-NoProfile", "-NonInteractive", "-File", path).CombinedOutput()
	if err != nil {
		t.Fatalf("pwsh harness failed: %v\noutput:\n%s\nscript:\n%s", err, out, script)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		for _, key := range []string{"kind=", "mutated=", "reason=", "group_sid=", "group_name=", "enabled=", "unresolved=", "unresolved_list=", "ctx_sid=", "ctx_name=", "ctx_member_sid=", "ctx_member_name=", "msg="} {
			if strings.HasPrefix(line, key) {
				got[strings.TrimSuffix(key, "=")] = strings.TrimPrefix(line, key)
			}
		}
	}
	if _, ok := got["kind"]; !ok {
		t.Fatalf("no RESULT lines from harness, output:\n%s\nscript:\n%s", out, script)
	}
	return got
}

// TestLocalUserClient_LastAdminGuardPwshExecutable executes the shipped
// last-administrator guard fragment under pwsh for all three guarded
// operations (local_user Delete/Disable, local_group_member Remove from
// Administrators). It is the behavioural core of C1–C3 and C5 at the
// PowerShell layer: sole-admin refusal before the mutation sentinel,
// second-admin and non-admin proceeds, the unresolved-principal counting
// rule (domain/nested/orphaned members and disabled locals never count),
// fail-closed enumeration and target-lookup failures, the group_not_found
// skip, and RID 500 counting like any enabled local administrator. The
// lab leg (C4) additionally proves the same decisions against a real host.
func TestLocalUserClient_LastAdminGuardPwshExecutable(t *testing.T) {
	pwshPath, ok := fpPwshBinary(t)
	if !ok {
		return
	}
	const (
		aliceSID    = "S-1-5-21-111-222-333-1001"
		bobSID      = "S-1-5-21-111-222-333-1002"
		carolSID    = "S-1-5-21-111-222-333-1003"
		admin500SID = "S-1-5-21-111-222-333-500"
		domainSID   = "S-1-5-21-999-888-777-2001"
		nestedSID   = "S-1-5-21-111-222-333-2002"
		orphanSID   = "S-1-5-21-111-222-333-9999"
	)
	aliceMember := la645MemberFixture{sid: aliceSID, name: "alice", source: "Local", objectClass: "User"}
	bobMember := la645MemberFixture{sid: bobSID, name: "bob", source: "Local", objectClass: "User"}
	aliceUser := la645UserFixture{sid: aliceSID, name: "alice", enabled: true}
	bobUser := la645UserFixture{sid: bobSID, name: "bob", enabled: true}

	// Core matrix, run against all three operations' shipped fragments.
	core := []la645Case{
		{
			name:            "sole-admin-refused",
			targetSID:       aliceSID,
			members:         []la645MemberFixture{aliceMember},
			users:           []la645UserFixture{aliceUser},
			wantKind:        "last_administrator",
			wantReason:      "sole_enabled_administrator",
			checkEnabled:    true,
			wantEnabled:     "1",
			checkUnresolved: true,
			wantUnresolved:  "0",
			wantMsg:         []string{"'alice'", aliceSID, "Administrators", administratorsGroupSID, "sole remaining enabled local administrator", "unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply"},
		},
		{
			name:        "second-admin-proceeds",
			targetSID:   aliceSID,
			members:     []la645MemberFixture{aliceMember, bobMember},
			users:       []la645UserFixture{aliceUser, bobUser},
			wantMutated: true,
		},
		{
			// Unresolved-principal rule: a domain principal, a nested
			// group and an orphaned SID never count as remaining
			// administrators, and neither does a disabled local admin
			// (resolved, so not unresolved either). Alice stays sole.
			name:      "unresolved-never-counted",
			targetSID: aliceSID,
			members: []la645MemberFixture{
				aliceMember,
				{sid: domainSID, name: "DOMAIN\\bob", source: "ActiveDirectory", objectClass: "User"},
				{sid: nestedSID, name: "helpdesk", source: "Local", objectClass: "Group"},
				{sid: orphanSID, name: "orphan", source: "Unknown", objectClass: "Unknown"},
				{sid: carolSID, name: "carol", source: "Local", objectClass: "User"},
			},
			users: []la645UserFixture{
				aliceUser,
				{sid: carolSID, name: "carol", enabled: false},
			},
			wantKind:             "last_administrator",
			wantReason:           "sole_enabled_administrator",
			checkEnabled:         true,
			wantEnabled:          "1",
			checkUnresolved:      true,
			wantUnresolved:       "3",
			wantMsg:              []string{"'alice'", aliceSID, "unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply"},
			wantUnresolvedList:   []string{domainSID, nestedSID, orphanSID},
			wantUnresolvedAbsent: []string{carolSID, aliceSID},
		},
		{
			name:        "target-not-admin-proceeds",
			targetSID:   aliceSID,
			members:     []la645MemberFixture{bobMember},
			users:       []la645UserFixture{aliceUser, bobUser},
			wantMutated: true,
		},
		{
			name:        "disabled-target-proceeds",
			targetSID:   aliceSID,
			members:     []la645MemberFixture{aliceMember},
			users:       []la645UserFixture{{sid: aliceSID, name: "alice", enabled: false}},
			wantMutated: true,
		},
		{
			name:            "enumeration-failure-fail-closed",
			targetSID:       aliceSID,
			members:         []la645MemberFixture{aliceMember},
			users:           []la645UserFixture{aliceUser},
			enumThrow:       "Access is denied while enumerating Administrators",
			wantKind:        "last_administrator",
			wantReason:      "enumeration_failed",
			checkEnabled:    true,
			wantEnabled:     "",
			checkUnresolved: true,
			wantUnresolved:  "",
			wantMsg:         []string{aliceSID, "Administrators", administratorsGroupSID, "could not be determined", "unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply"},
		},
		{
			// F1-adjacent narrowing: a generic "... was not found"
			// enumeration error that does not name the group must NOT
			// be classified group_missing (which would skip the guard
			// fail-open); it refuses fail-closed instead.
			name:            "enumeration-generic-not-found-fail-closed",
			targetSID:       aliceSID,
			members:         []la645MemberFixture{aliceMember},
			users:           []la645UserFixture{aliceUser},
			enumThrow:       "A member principal was not found on this host.",
			wantKind:        "last_administrator",
			wantReason:      "enumeration_failed",
			checkEnabled:    true,
			wantEnabled:     "",
			checkUnresolved: true,
			wantUnresolved:  "",
			wantMsg:         []string{aliceSID, "Administrators", administratorsGroupSID, "could not be determined"},
		},
		{
			// Non-target lookup failures stay unresolved and are never
			// counted: bob's RPC failure does not count as a remaining
			// administrator, so alice stays sole (not target_lookup_failed).
			name:               "nontarget-lookup-failure-unresolved",
			targetSID:          aliceSID,
			members:            []la645MemberFixture{aliceMember, bobMember},
			users:              []la645UserFixture{aliceUser},
			userThrows:         map[string]string{bobSID: "The RPC server is unavailable."},
			wantKind:           "last_administrator",
			wantReason:         "sole_enabled_administrator",
			checkEnabled:       true,
			wantEnabled:        "1",
			checkUnresolved:    true,
			wantUnresolved:     "1",
			wantMsg:            []string{"'alice'", aliceSID, "sole remaining enabled local administrator"},
			wantUnresolvedList: []string{bobSID},
		},
		{
			// Domain target: Get-LocalUser throws UserNotFound for a
			// domain principal, which is not a local user — the
			// operation proceeds (existing semantics).
			name:      "domain-target-not-found-proceeds",
			targetSID: domainSID,
			members: []la645MemberFixture{
				{sid: domainSID, name: "DOMAIN\\bob", source: "ActiveDirectory", objectClass: "User"},
				bobMember,
			},
			users:       []la645UserFixture{bobUser},
			wantMutated: true,
		},
		{
			// Nested-group target (F2 pin): a target whose only
			// Administrators presence is a nested group is outside
			// the guard on the target side too — Get-LocalUser throws
			// UserNotFound for the group SID and the operation proceeds.
			name:      "nested-target-proceeds",
			targetSID: nestedSID,
			members: []la645MemberFixture{
				{sid: nestedSID, name: "helpdesk", source: "Local", objectClass: "Group"},
				bobMember,
			},
			users:       []la645UserFixture{bobUser},
			wantMutated: true,
		},
		{
			// group_not_found keeps idempotent semantics: the guard is
			// skipped and the mutation's own handling decides.
			name:        "group-not-found-skips-guard",
			targetSID:   aliceSID,
			members:     []la645MemberFixture{aliceMember},
			users:       []la645UserFixture{aliceUser},
			enumThrow:   "The group 'S-1-5-32-544' was not found on this host.",
			wantMutated: true,
		},
	}
	for _, tc := range core {
		for _, op := range []string{"disable", "delete", "remove"} {
			tc := tc
			tc.op = op
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				fragment := la645CaptureFragment(t, op, tc.targetSID)
				got := la645RunCase(t, pwshPath, fragment, tc)
				la645Assert(t, got, tc)
			})
		}
	}

	// windows_local_user only: the lookupTarget pre-check distinguishes an
	// already-absent target (guard skipped, mutation stays idempotent)
	// from a target that cannot be verified (fail closed).
	for _, op := range []string{"disable", "delete"} {
		absent := la645Case{
			name:        "target-absent-skips-guard",
			op:          op,
			targetSID:   aliceSID,
			members:     []la645MemberFixture{bobMember},
			users:       []la645UserFixture{bobUser},
			wantMutated: true,
		}
		t.Run(op+"/"+absent.name, func(t *testing.T) {
			fragment := la645CaptureFragment(t, op, absent.targetSID)
			la645Assert(t, la645RunCase(t, pwshPath, fragment, absent), absent)
		})
		lookupFail := la645Case{
			name:            "target-lookup-failure-fail-closed",
			op:              op,
			targetSID:       aliceSID,
			members:         []la645MemberFixture{aliceMember},
			users:           []la645UserFixture{aliceUser},
			userThrows:      map[string]string{aliceSID: "The RPC server is unavailable."},
			wantKind:        "last_administrator",
			wantReason:      "target_lookup_failed",
			checkEnabled:    true,
			wantEnabled:     "",
			checkUnresolved: true,
			wantUnresolved:  "",
			wantMsg:         []string{aliceSID, "could not be verified", "Administrators", administratorsGroupSID, "unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply"},
			wantCtx:         map[string]string{"ctx_sid": aliceSID, "ctx_name": aliceSID},
		}
		t.Run(op+"/"+lookupFail.name, func(t *testing.T) {
			fragment := la645CaptureFragment(t, op, lookupFail.targetSID)
			la645Assert(t, la645RunCase(t, pwshPath, fragment, lookupFail), lookupFail)
		})
		// F1 in-loop pin (LU): the pre-check (Get-LocalUser call 1 for
		// alice) succeeds, then the per-member lookup for the target
		// (call 2) throws a non-not-found error — the in-loop catch must
		// refuse fail-closed with target_lookup_failed before the
		// mutation, instead of leaving the target uncounted.
		inLoop := la645Case{
			name:               "inloop-target-lookup-failure-fail-closed",
			op:                 op,
			targetSID:          aliceSID,
			members:            []la645MemberFixture{aliceMember, bobMember},
			users:              []la645UserFixture{aliceUser, bobUser},
			userThrows:         map[string]string{aliceSID: "The RPC server is unavailable."},
			userThrowsFromCall: map[string]int{aliceSID: 2},
			wantKind:           "last_administrator",
			wantReason:         "target_lookup_failed",
			checkEnabled:       true,
			wantEnabled:        "",
			checkUnresolved:    true,
			wantUnresolved:     "",
			wantMsg:            []string{"'alice'", aliceSID, "could not be verified", "Administrators", administratorsGroupSID, "unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply"},
			wantCtx:            map[string]string{"ctx_sid": aliceSID, "ctx_name": "alice"},
		}
		t.Run(op+"/"+inLoop.name, func(t *testing.T) {
			fragment := la645CaptureFragment(t, op, inLoop.targetSID)
			la645Assert(t, la645RunCase(t, pwshPath, fragment, inLoop), inLoop)
		})
	}

	// F1 in-loop pin (LGM): Remove has no lookupTarget pre-check, so the
	// per-member catch is the only target protection — a non-not-found
	// throw for the target member must refuse with target_lookup_failed
	// (member_sid/member_name context) before Remove-LocalGroupMember.
	lgmInLoop := la645Case{
		name:            "inloop-target-lookup-failure-fail-closed",
		op:              "remove",
		targetSID:       aliceSID,
		members:         []la645MemberFixture{aliceMember, bobMember},
		users:           []la645UserFixture{aliceUser, bobUser},
		userThrows:      map[string]string{aliceSID: "The RPC server is unavailable."},
		wantKind:        "last_administrator",
		wantReason:      "target_lookup_failed",
		checkEnabled:    true,
		wantEnabled:     "",
		checkUnresolved: true,
		wantUnresolved:  "",
		wantMsg:         []string{"'alice'", aliceSID, "could not be verified", "Administrators", administratorsGroupSID, "unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply"},
		wantCtx:         map[string]string{"ctx_member_sid": aliceSID, "ctx_member_name": "alice"},
	}
	t.Run("remove/"+lgmInLoop.name, func(t *testing.T) {
		fragment := la645CaptureFragment(t, "remove", lgmInLoop.targetSID)
		la645Assert(t, la645RunCase(t, pwshPath, fragment, lgmInLoop), lgmInLoop)
	})

	// C3: RID 500 (built-in Administrator) counts like any enabled local
	// administrator on the Disable path — refused while sole, proceeds
	// when another enabled local administrator remains.
	rid500Cases := []la645Case{
		{
			name:            "rid500-sole-admin-refused",
			op:              "disable",
			targetSID:       admin500SID,
			members:         []la645MemberFixture{{sid: admin500SID, name: "Administrator", source: "Local", objectClass: "User"}},
			users:           []la645UserFixture{{sid: admin500SID, name: "Administrator", enabled: true}},
			wantKind:        "last_administrator",
			wantReason:      "sole_enabled_administrator",
			checkEnabled:    true,
			wantEnabled:     "1",
			checkUnresolved: true,
			wantUnresolved:  "0",
			wantMsg:         []string{"'Administrator'", admin500SID, "sole remaining enabled local administrator", "unsafe_allow_last_admin_removal = true to proceed anyway", "intervening terraform apply"},
		},
		{
			name:        "rid500-with-other-admin-proceeds",
			op:          "disable",
			targetSID:   admin500SID,
			members:     []la645MemberFixture{{sid: admin500SID, name: "Administrator", source: "Local", objectClass: "User"}, bobMember},
			users:       []la645UserFixture{{sid: admin500SID, name: "Administrator", enabled: true}, bobUser},
			wantMutated: true,
		},
	}
	for _, tc := range rid500Cases {
		t.Run(tc.op+"/"+tc.name, func(t *testing.T) {
			fragment := la645CaptureFragment(t, tc.op, tc.targetSID)
			la645Assert(t, la645RunCase(t, pwshPath, fragment, tc), tc)
		})
	}
}

// la645Assert checks one harness RESULT map against its case expectations:
// mutation reachability is the core assertion (refused cases must never
// reach the sentinel that stands for the mutating cmdlet).
func la645Assert(t *testing.T, got map[string]string, tc la645Case) {
	t.Helper()
	mutated := strings.EqualFold(got["mutated"], "true")
	if mutated != tc.wantMutated {
		t.Errorf("mutated = %v (%q), want %v; result: %v", mutated, got["mutated"], tc.wantMutated, got)
	}
	if got["kind"] != tc.wantKind {
		t.Errorf("kind = %q, want %q; result: %v", got["kind"], tc.wantKind, got)
	}
	if tc.wantKind != "" {
		if got["reason"] != tc.wantReason {
			t.Errorf("reason = %q, want %q; result: %v", got["reason"], tc.wantReason, got)
		}
		if got["group_sid"] != administratorsGroupSID {
			t.Errorf("group_sid = %q, want %q; result: %v", got["group_sid"], administratorsGroupSID, got)
		}
		if got["group_name"] != "Administrators" {
			t.Errorf("group_name = %q, want %q; result: %v", got["group_name"], "Administrators", got)
		}
	}
	if tc.checkEnabled && got["enabled"] != tc.wantEnabled {
		t.Errorf("enabled_administrator_count = %q, want %q; result: %v", got["enabled"], tc.wantEnabled, got)
	}
	if tc.checkUnresolved && got["unresolved"] != tc.wantUnresolved {
		t.Errorf("unresolved_member_count = %q, want %q; result: %v", got["unresolved"], tc.wantUnresolved, got)
	}
	for key, want := range tc.wantCtx {
		if got[key] != want {
			t.Errorf("ctx %s = %q, want %q; result: %v", key, got[key], want, got)
		}
	}
	for _, want := range tc.wantMsg {
		if !strings.Contains(got["msg"], want) {
			t.Errorf("msg missing %q: %q", want, got["msg"])
		}
	}
	for _, want := range tc.wantUnresolvedList {
		if !strings.Contains(got["unresolved_list"], want) {
			t.Errorf("unresolved_members missing %q: %q", want, got["unresolved_list"])
		}
	}
	for _, absent := range tc.wantUnresolvedAbsent {
		if strings.Contains(got["unresolved_list"], absent) {
			t.Errorf("unresolved_members must not contain %q: %q", absent, got["unresolved_list"])
		}
	}
}
