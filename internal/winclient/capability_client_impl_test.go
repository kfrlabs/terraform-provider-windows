// Package winclient — unit tests for CapabilityClientImpl.
//
// These tests stub the package-level seam runCapabilityPowerShell to inject
// scripted stdout/stderr/err triples. They never open a real SSH connection.
//
// Edge cases covered (windows_capability spec v1):
//
//	limit_access without source -> invalid_parameter before any PS call
//	already installed           -> Create/Update script skips Add (host-side)
//	already absent              -> Delete is a silent no-op success
//	not_found (unknown name)    -> Read (nil, nil), Create errors, Delete ok
//	catalog-absent empty Name  -> Read (nil, nil); apply not_found precheck
//	source_missing / download   -> typed kinds with DISM log hints
//	restart_needed              -> restart_pending via side-channel OR
//	transitional states         -> typed transitional_state errors on apply;
//	                             post-remove InstallPending likewise
//	post-install InstallPending -> transitional_state (Create and Update);
//	                             Staged only with a pending restart
//	post-remove Installed/Staged-without-Removed/unexpected state
//	                             -> remove_failed; Staged+Removed accepted;
//	                             post-remove/pre-check UninstallPending
//	                             accepted as a successful removal
//	module_missing              -> typed kind, script never exits the session
//	timeout / transport / bad JSON -> timeout / unknown kinds
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func newCapTestClient(t *testing.T) *CapabilityClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "wincap01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewCapabilityClient(c)
}

// stubCapRun replaces runCapabilityPowerShell for the duration of a test.
func stubCapRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runCapabilityPowerShell
	runCapabilityPowerShell = fn
	return func() { runCapabilityPowerShell = prev }
}

func capOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func capErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

func capData(name, state string) map[string]any {
	return map[string]any{
		"name":            name,
		"display_name":    "Capability " + name,
		"installed":       state == "Installed",
		"install_state":   state,
		"restart_pending": false,
	}
}

func capApplyData(state string, restartNeeded, restartPending bool) map[string]any {
	return map[string]any{
		"capability":      capData(capTestName, state),
		"restart_needed":  restartNeeded,
		"restart_pending": restartPending,
		"online":          true,
		"removed":         false,
	}
}

const capTestName = "OpenSSH.Server~~~~0.0.1.0"

// -----------------------------------------------------------------------------
// CapabilityError type
// -----------------------------------------------------------------------------

func TestCapabilityError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying")
	e := NewCapabilityError(CapabilityErrorTimeout, "install timed out", cause,
		map[string]string{"name": capTestName})
	if !errors.Is(e, cause) {
		t.Error("Unwrap mismatch")
	}
	msg := e.Error()
	if !strings.Contains(msg, "timeout") || !strings.Contains(msg, "install timed out") ||
		!strings.Contains(msg, "underlying") {
		t.Errorf("Error() unexpected: %q", msg)
	}
	e2 := NewCapabilityError(CapabilityErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
	if e2.Unwrap() != nil {
		t.Error("Unwrap() should be nil when no cause")
	}
}

func TestCapabilityError_Is_And_IsCapabilityError(t *testing.T) {
	e := NewCapabilityError(CapabilityErrorNotFound, "x", nil, nil)
	if !errors.Is(e, ErrCapabilityNotFound) {
		t.Error("errors.Is(ErrCapabilityNotFound) should match by kind")
	}
	if errors.Is(e, ErrCapabilityPermissionDenied) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsCapabilityError(e, CapabilityErrorNotFound) {
		t.Error("IsCapabilityError should match")
	}
	if IsCapabilityError(errors.New("plain"), CapabilityErrorNotFound) {
		t.Error("IsCapabilityError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-CapabilityError should be false")
	}
}

func TestCapabilityError_Sentinels(t *testing.T) {
	pairs := []struct {
		s    *CapabilityError
		kind CapabilityErrorKind
	}{
		{ErrCapabilityNotFound, CapabilityErrorNotFound},
		{ErrCapabilityPermissionDenied, CapabilityErrorPermissionDenied},
		{ErrCapabilitySourceMissing, CapabilityErrorSourceMissing},
		{ErrCapabilityInvalidParameter, CapabilityErrorInvalidParameter},
		{ErrCapabilityInstallFailed, CapabilityErrorInstallFailed},
		{ErrCapabilityDownloadFailed, CapabilityErrorDownloadFailed},
		{ErrCapabilityRemoveFailed, CapabilityErrorRemoveFailed},
		{ErrCapabilityModuleMissing, CapabilityErrorModuleMissing},
		{ErrCapabilityTransitionalState, CapabilityErrorTransitionalState},
		{ErrCapabilityTimeout, CapabilityErrorTimeout},
		{ErrCapabilityUnknown, CapabilityErrorUnknown},
	}
	for _, p := range pairs {
		if p.s.Kind != string(p.kind) {
			t.Errorf("sentinel kind = %q, want %q", p.s.Kind, p.kind)
		}
		if p.s.Resource != "windows_capability" {
			t.Errorf("sentinel resource = %q, want windows_capability", p.s.Resource)
		}
	}
}

func TestMapCapabilityKind(t *testing.T) {
	cases := map[string]CapabilityErrorKind{
		"not_found":               CapabilityErrorNotFound,
		"permission_denied":       CapabilityErrorPermissionDenied,
		"source_missing":          CapabilityErrorSourceMissing,
		"invalid_parameter":       CapabilityErrorInvalidParameter,
		"install_failed":          CapabilityErrorInstallFailed,
		"download_failed":         CapabilityErrorDownloadFailed,
		"remove_failed":           CapabilityErrorRemoveFailed,
		"module_missing":          CapabilityErrorModuleMissing,
		"transitional_state":      CapabilityErrorTransitionalState,
		"timeout":                 CapabilityErrorTimeout,
		"insufficient_disk_space": CapabilityErrorInsufficientDiskSpace,
		"unknown":                 CapabilityErrorUnknown,
		"":                        CapabilityErrorUnknown,
		"weird_kind":              CapabilityErrorUnknown,
	}
	for in, want := range cases {
		if got := mapCapabilityKind(in); got != want {
			t.Errorf("mapCapabilityKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewCapabilityClient_NotNil(t *testing.T) {
	if newCapTestClient(t) == nil {
		t.Fatal("NewCapabilityClient must not return nil")
	}
}

func TestCapabilityClient_ImplementsInterface(t *testing.T) {
	var _ CapabilityClient = (*CapabilityClientImpl)(nil)
}

// -----------------------------------------------------------------------------
// Pure payload helpers
// -----------------------------------------------------------------------------

func TestToCapabilityState_Nil(t *testing.T) {
	if toCapabilityState(nil) != nil {
		t.Error("toCapabilityState(nil) must return nil")
	}
}

func TestToCapabilityState_AllFieldsAndInstalledDerived(t *testing.T) {
	got := toCapabilityState(&capabilityDataPayload{
		Name: capTestName, DisplayName: "OpenSSH Server", Installed: true,
		InstallState: "Installed", RestartPending: true,
	})
	if got.Name != capTestName || got.DisplayName != "OpenSSH Server" ||
		!got.Installed || got.InstallState != CapabilityInstallStateInstalled || !got.RestartPending {
		t.Errorf("unexpected: %+v", got)
	}
	// Payload disagreement: Installed is derived from InstallState.
	staged := toCapabilityState(&capabilityDataPayload{
		Name: capTestName, Installed: true, InstallState: "Staged",
	})
	if staged.Installed {
		t.Error("Installed must be false when install_state is Staged, payload aside")
	}
	installed := toCapabilityState(&capabilityDataPayload{
		Name: capTestName, Installed: false, InstallState: "Installed",
	})
	if !installed.Installed {
		t.Error("Installed must be true when install_state is Installed, payload aside")
	}
	// Empty install_state keeps the payload Installed value.
	empty := toCapabilityState(&capabilityDataPayload{Name: capTestName, Installed: true})
	if !empty.Installed {
		t.Error("empty install_state must keep payload Installed")
	}
}

func TestStateFromCapabilityPayload(t *testing.T) {
	if stateFromCapabilityPayload(nil, CapabilityInput{Name: capTestName}) != nil {
		t.Error("nil payload must yield nil state")
	}
	if stateFromCapabilityPayload(&capabilityApplyPayload{}, CapabilityInput{Name: capTestName}) != nil {
		t.Error("payload without capability must yield nil state")
	}
	in := CapabilityInput{Name: capTestName, Source: `C:\FoD`, LimitAccess: true}
	p := &capabilityApplyPayload{
		Capability:    &capabilityDataPayload{Name: capTestName, InstallState: "Installed"},
		RestartNeeded: true,
	}
	st := stateFromCapabilityPayload(p, in)
	if st == nil || !st.RestartPending {
		t.Errorf("restart_needed side-channel must fold into RestartPending: %+v", st)
	}
	if st.Source != `C:\FoD` || !st.LimitAccess {
		t.Errorf("source/limit_access must mirror input: %+v", st)
	}
	// restart_pending side-channel alone also folds in.
	p2 := &capabilityApplyPayload{
		Capability:     &capabilityDataPayload{Name: capTestName, InstallState: "Installed"},
		RestartPending: true,
	}
	if st2 := stateFromCapabilityPayload(p2, in); st2 == nil || !st2.RestartPending {
		t.Errorf("restart_pending side-channel must fold in: %+v", st2)
	}
}

// -----------------------------------------------------------------------------
// Input validation short-circuits (no PS call)
// -----------------------------------------------------------------------------

func TestCapabilityRead_EmptyName(t *testing.T) {
	called := false
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	for _, name := range []string{"", "   "} {
		if _, err := c.Read(context.Background(), name); !IsCapabilityError(err, CapabilityErrorInvalidParameter) {
			t.Errorf("name %q: expected invalid_parameter, got %v", name, err)
		}
	}
	if called {
		t.Error("empty name must fail before any PS call")
	}
}

func TestCapabilityCreate_EmptyName(t *testing.T) {
	called := false
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Create(context.Background(), CapabilityInput{}); !IsCapabilityError(err, CapabilityErrorInvalidParameter) {
		t.Errorf("expected invalid_parameter, got %v", err)
	}
	if called {
		t.Error("empty name must fail before any PS call")
	}
}

func TestCapabilityCreate_LimitAccessWithoutSource(t *testing.T) {
	called := false
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	for _, op := range []string{"create", "update"} {
		var err error
		if op == "create" {
			_, err = c.Create(context.Background(), CapabilityInput{Name: capTestName, LimitAccess: true})
		} else {
			_, err = c.Update(context.Background(), CapabilityInput{Name: capTestName, LimitAccess: true, Source: "  "})
		}
		if !IsCapabilityError(err, CapabilityErrorInvalidParameter) {
			t.Errorf("%s: expected invalid_parameter, got %v", op, err)
		}
		if err != nil && !strings.Contains(err.Error(), "limit_access") {
			t.Errorf("%s: error should mention limit_access: %v", op, err)
		}
	}
	if called {
		t.Error("limit_access without source must fail before any PS call")
	}
}

func TestCapabilityDelete_EmptyName(t *testing.T) {
	c := newCapTestClient(t)
	if _, err := c.Delete(context.Background(), "  "); !IsCapabilityError(err, CapabilityErrorInvalidParameter) {
		t.Errorf("expected invalid_parameter, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestCapabilityRead_HappyPath_Installed(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return capOK(t, capData(capTestName, "Installed")), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Read(context.Background(), capTestName)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st == nil || st.Name != capTestName || !st.Installed || st.InstallState != CapabilityInstallStateInstalled {
		t.Errorf("unexpected state: %+v", st)
	}
	if !strings.Contains(captured, "'"+capTestName+"'") {
		t.Errorf("script missing psQuote'd name")
	}
	if !strings.Contains(captured, "Read-Capability -Name") {
		t.Errorf("script must invoke Read-Capability")
	}
	if !strings.Contains(captured, "Get-WindowsCapability") {
		t.Errorf("script must call Get-WindowsCapability")
	}
}

func TestCapabilityRead_AllStatesReturned(t *testing.T) {
	for _, state := range []string{"NotPresent", "Staged", "InstallPending", "UninstallPending"} {
		restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return capOK(t, capData(capTestName, state)), "", nil
		})
		c := newCapTestClient(t)
		st, err := c.Read(context.Background(), capTestName)
		restore()
		if err != nil {
			t.Fatalf("state %s: Read: %v", state, err)
		}
		// Winclient Read contract: every catalog-known capability is
		// returned whatever its State; only the resource removes NotPresent.
		if st == nil || string(st.InstallState) != state || st.Installed {
			t.Errorf("state %s: unexpected %+v", state, st)
		}
	}
}

func TestCapabilityRead_NullData_NotFound(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Read(context.Background(), capTestName)
	if err != nil {
		t.Fatalf("null data must be (nil, nil), got %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state, got %+v", st)
	}
}

// F05: Get-WindowsCapability for a catalog-absent name returns a non-null
// object with Name=$null/State=NotPresent (verified live on LAB 203),
// not $null. An empty/whitespace host Name in the payload is the
// catalog-absent signal and must map to the same (nil, nil) not-found
// result as null data — never a CapabilityState with an empty Name that
// callers could echo back under the configured name. A catalog-known
// NotPresent capability keeps its real Name and is still returned
// (TestCapabilityRead_AllStatesReturned).
func TestCapabilityRead_EmptyHostNamePayload_NotFound(t *testing.T) {
	for _, hostName := range []string{"", "   "} {
		var captured string
		restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
			captured = script
			return capOK(t, capData(hostName, "NotPresent")), "", nil
		})
		c := newCapTestClient(t)
		st, err := c.Read(context.Background(), capTestName)
		restore()
		if err != nil {
			t.Fatalf("host name %q: empty-name payload must be (nil, nil), got %v", hostName, err)
		}
		if st != nil {
			t.Errorf("host name %q: expected nil state for catalog-absent payload, got %+v", hostName, st)
		}
		if !strings.Contains(captured, "[string]::IsNullOrWhiteSpace([string]$cap.Name)") {
			t.Errorf("host name %q: read script must guard the empty host Name host-side", hostName)
		}
	}
}

func TestCapabilityRead_NotFoundViaKind(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capErr(t, "not_found", "No match was found"), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Read(context.Background(), capTestName)
	if err != nil {
		t.Errorf("not_found should be swallowed by Read, got %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state, got %+v", st)
	}
}

func TestCapabilityRead_PermissionDenied(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capErr(t, "permission_denied", "Access is denied"), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	_, err := c.Read(context.Background(), capTestName)
	if !IsCapabilityError(err, CapabilityErrorPermissionDenied) {
		t.Fatalf("expected permission_denied, got %v", err)
	}
	if !strings.Contains(err.Error(), "Local Administrator") {
		t.Errorf("missing admin hint: %s", err.Error())
	}
}

func TestCapabilityRead_ModuleMissing(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capErr(t, "module_missing", "cmdlet not available"), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Read(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorModuleMissing) {
		t.Errorf("expected module_missing, got %v", err)
	}
}

func TestCapabilityRead_UnknownKind(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capErr(t, "weird_kind", "boom"), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Read(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestCapabilityRead_TransportError(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "stdout-junk", "stderr-junk", errors.New("ssh: tcp reset")
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Read(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestCapabilityRead_Timeout(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()
	c := newCapTestClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Read(ctx, capTestName)
	if !IsCapabilityError(err, CapabilityErrorTimeout) {
		t.Fatalf("expected timeout, got %v", err)
	}
	if !strings.Contains(err.Error(), capTestName) {
		t.Errorf("timeout error should reference capability name: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "many minutes") {
		t.Errorf("timeout error should hint at long installs: %s", err.Error())
	}
}

func TestCapabilityRead_NoEnvelope(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "WARNING: no JSON\n", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Read(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("missing envelope should yield unknown, got %v", err)
	}
}

func TestCapabilityRead_MalformedJSON(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "{not:valid,json}\n", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Read(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("malformed JSON should yield unknown, got %v", err)
	}
}

func TestCapabilityRead_UnparseablePayload(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":"not-an-object"}` + "\n", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Read(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("expected unknown for unparseable payload, got %v", err)
	}
}

func TestCapabilityRead_QuoteEscaping(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return capOK(t, capData("Foo'Bar", "Installed")), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Read(context.Background(), "Foo'Bar"); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !strings.Contains(captured, "Foo''Bar") {
		t.Errorf("single quote in name must be doubled by psQuote")
	}
}

// -----------------------------------------------------------------------------
// Create / Update (shared apply path)
// -----------------------------------------------------------------------------

func TestCapabilityCreate_HappyPath(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return capOK(t, capApplyData("Installed", false, false)), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Create(context.Background(), CapabilityInput{
		Name: capTestName, Source: `C:\FoD`, LimitAccess: true,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st == nil || !st.Installed || st.Name != capTestName {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.Source != `C:\FoD` || !st.LimitAccess {
		t.Errorf("source/limit_access must mirror input: %+v", st)
	}
	for _, want := range []string{
		"Invoke-CapabilityApply -Name '" + capTestName + "'",
		`-Source 'C:\FoD'`,
		"-LimitAccess:$true",
		"Add-WindowsCapability",
		"Ensure-CapabilityCmdlets",
	} {
		if !strings.Contains(captured, want) {
			t.Errorf("create script missing %q", want)
		}
	}
}

func TestCapabilityCreate_RestartNeededSideChannel(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		// capability.restart_pending=false, restart_needed=true at top level.
		return capOK(t, capApplyData("Installed", true, false)), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Create(context.Background(), CapabilityInput{Name: capTestName})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st == nil || !st.RestartPending {
		t.Errorf("restart_needed must surface as RestartPending: %+v", st)
	}
}

func TestCapabilityCreate_ErrorKinds(t *testing.T) {
	cases := []struct {
		kind    string
		want    CapabilityErrorKind
		hintSub string
	}{
		{"not_found", CapabilityErrorNotFound, ""},
		{"source_missing", CapabilityErrorSourceMissing, "dism.log"},
		{"download_failed", CapabilityErrorDownloadFailed, "dism.log"},
		{"transitional_state", CapabilityErrorTransitionalState, ""},
		{"permission_denied", CapabilityErrorPermissionDenied, "Local Administrator"},
		{"install_failed", CapabilityErrorInstallFailed, ""},
		{"module_missing", CapabilityErrorModuleMissing, ""},
		{"invalid_parameter", CapabilityErrorInvalidParameter, ""},
	}
	for _, tc := range cases {
		restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return capErr(t, tc.kind, "remote failure"), "", nil
		})
		c := newCapTestClient(t)
		_, err := c.Create(context.Background(), CapabilityInput{Name: capTestName})
		restore()
		if !IsCapabilityError(err, tc.want) {
			t.Errorf("kind %s: expected %s, got %v", tc.kind, tc.want, err)
			continue
		}
		if !strings.Contains(err.Error(), "capability create:") {
			t.Errorf("kind %s: error should carry op prefix, got: %v", tc.kind, err)
		}
		if tc.hintSub != "" && !strings.Contains(err.Error(), tc.hintSub) {
			t.Errorf("kind %s: missing hint %q in: %v", tc.kind, tc.hintSub, err)
		}
	}
}

func TestCapabilityCreate_Timeout(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()
	c := newCapTestClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Create(ctx, CapabilityInput{Name: capTestName})
	if !IsCapabilityError(err, CapabilityErrorTimeout) {
		t.Errorf("expected timeout (wrapped), got %v", err)
	}
}

func TestCapabilityCreate_TransportError(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "junk", "junk", errors.New("ssh: tcp reset")
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Create(context.Background(), CapabilityInput{Name: capTestName}); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestCapabilityCreate_BadPayload(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":42}` + "\n", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Create(context.Background(), CapabilityInput{Name: capTestName}); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("expected unknown for bad payload, got %v", err)
	}
}

func TestCapabilityCreate_NoCapabilityObject(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capOK(t, map[string]any{"capability": nil, "restart_needed": false}), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	_, err := c.Create(context.Background(), CapabilityInput{Name: capTestName})
	if !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("expected unknown for missing capability object, got %v", err)
	}
	if err != nil && !strings.Contains(err.Error(), "no capability object") {
		t.Errorf("error should explain missing object: %v", err)
	}
}

func TestCapabilityUpdate_HappyPath(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return capOK(t, capApplyData("Installed", false, true)), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Update(context.Background(), CapabilityInput{Name: capTestName})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || !st.RestartPending {
		t.Errorf("restart side-channel must fold in: %+v", st)
	}
	if !strings.Contains(captured, "-LimitAccess:$false") {
		t.Errorf("limit_access=false must render -LimitAccess:$false")
	}
	if !strings.Contains(captured, "Invoke-CapabilityApply") {
		t.Errorf("update must reuse the apply script")
	}
}

func TestCapabilityUpdate_ErrorCarriesOpPrefix(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capErr(t, "install_failed", "add failed"), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	_, err := c.Update(context.Background(), CapabilityInput{Name: capTestName})
	if !IsCapabilityError(err, CapabilityErrorInstallFailed) {
		t.Errorf("expected install_failed, got %v", err)
	}
	if err != nil && !strings.Contains(err.Error(), "capability update:") {
		t.Errorf("update error should carry op prefix, got: %v", err)
	}
}

// Script invariants: Add-WindowsCapability must never receive -Restart
// (the cmdlet has none and the provider never reboots), and no script may
// exit the shared persistent session.
func TestCapabilityCreate_NoRestartParam(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return capOK(t, capApplyData("Installed", true, true)), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Create(context.Background(), CapabilityInput{Name: capTestName, Source: `C:\FoD`, LimitAccess: true}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if strings.Contains(captured, "$params['Restart']") {
		t.Error("script must not pass -Restart to Add-WindowsCapability")
	}
	if strings.Contains(captured, "Remove-WindowsCapability -Restart") || strings.Contains(captured, "Add-WindowsCapability -Restart") {
		t.Error("script must never pass -Restart to the DISM capability cmdlets")
	}
	if !strings.Contains(captured, "RestartNeeded") {
		t.Error("script must probe RestartNeeded defensively")
	}
	if !strings.Contains(captured, "Test-Path") {
		t.Error("script must verify the source path host-side (Test-Path)")
	}
	if !strings.Contains(captured, "transitional_state") {
		t.Error("script must refuse to race transitional CBS states")
	}
}

// A post-install InstallPending must fail retryably as transitional_state
// (like UninstallPending), never persist as a silent success: the payload
// below simulates the host script reporting InstallPending after Add, and
// both the script text and the Go post-check must reject it.
func TestCapabilityCreate_PostInstallPendingTransitional(t *testing.T) {
	for _, state := range []string{"InstallPending", "UninstallPending"} {
		var captured string
		restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
			captured = script
			return capOK(t, capApplyData(state, false, false)), "", nil
		})
		c := newCapTestClient(t)
		_, err := c.Create(context.Background(), CapabilityInput{Name: capTestName})
		restore()
		if !IsCapabilityError(err, CapabilityErrorTransitionalState) {
			t.Errorf("post-install %s: expected transitional_state, got %v", state, err)
			continue
		}
		if !strings.Contains(captured, "after Add-WindowsCapability") {
			t.Errorf("post-install %s: script must refuse the transitional post-check state", state)
		}
	}
}

// F06: a catalog-absent name must fail as not_found at the apply
// pre-check, before Add-WindowsCapability is attempted — previously the
// pre-check only recognised a $null Get, Add silently no-oped on the
// empty-Name object, and the post-check misclassified the result as
// download_failed. The script text pins both empty-Name guards and the
// preserved catalog-known download_failed mapping (real-Name NotPresent
// post-check with no source, e.g. WMIC~~~~); the Go-side payload below
// pins the defense-in-depth mapping when an empty-Name apply payload
// reaches Go directly.
func TestCapabilityApply_CatalogAbsentEmptyNameNotFound(t *testing.T) {
	c := newCapTestClient(t)
	for _, op := range []string{"create", "update"} {
		var captured string
		restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
			captured = script
			d := capApplyData("NotPresent", false, false)
			if capObj, ok := d["capability"].(map[string]any); ok {
				capObj["name"] = ""
			}
			return capOK(t, d), "", nil
		})
		var err error
		if op == "create" {
			_, err = c.Create(context.Background(), CapabilityInput{Name: capTestName})
		} else {
			_, err = c.Update(context.Background(), CapabilityInput{Name: capTestName})
		}
		restore()
		if !IsCapabilityError(err, CapabilityErrorNotFound) {
			t.Errorf("%s: empty-Name apply payload: expected not_found, got %v", op, err)
			continue
		}
		if !strings.Contains(err.Error(), "capability "+op+":") {
			t.Errorf("%s: error should carry op prefix, got: %v", op, err)
		}
		if !strings.Contains(err.Error(), "was not found in the host capability catalog") {
			t.Errorf("%s: error should explain catalog absence, got: %v", op, err)
		}
		preIdx := strings.Index(captured, "[string]::IsNullOrWhiteSpace([string]$cur.Name)")
		addIdx := strings.Index(captured, "Add-WindowsCapability @params")
		if preIdx < 0 {
			t.Errorf("%s: apply script must guard the empty pre-check host Name", op)
		} else if addIdx < 0 || preIdx > addIdx {
			t.Errorf("%s: empty-Name pre-check guard must precede any Add attempt", op)
		}
		if !strings.Contains(captured, "[string]::IsNullOrWhiteSpace([string]$post.Name)") {
			t.Errorf("%s: apply script must guard the empty post-check host Name", op)
		}
		if !strings.Contains(captured, "Windows Update may be unreachable") {
			t.Errorf("%s: catalog-known download_failed post-check mapping must be preserved", op)
		}
	}
}

// Staged after Add is accepted only paired with a pending restart (the
// provider then emits its reboot-required warning); without one it means
// the install did not converge and must fail as install_failed.
func TestCapabilityCreate_PostInstallStagedHandling(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capOK(t, capApplyData("Staged", false, false)), "", nil
	})
	c := newCapTestClient(t)
	_, err := c.Create(context.Background(), CapabilityInput{Name: capTestName})
	restore()
	if !IsCapabilityError(err, CapabilityErrorInstallFailed) {
		t.Errorf("Staged without restart: expected install_failed, got %v", err)
	}

	restore = stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		// Staged with restart_needed=true at top level.
		return capOK(t, capApplyData("Staged", true, false)), "", nil
	})
	st, err := c.Create(context.Background(), CapabilityInput{Name: capTestName})
	restore()
	if err != nil {
		t.Fatalf("Staged with restart pending must be accepted, got %v", err)
	}
	if st == nil || st.InstallState != CapabilityInstallStateStaged || st.Installed || !st.RestartPending {
		t.Errorf("Staged with restart: unexpected state %+v", st)
	}
}

// The shared apply path must reject transitional/Staged-no-restart
// post-install states on Update exactly as on Create (op prefix aside):
// accepting InstallPending would persist installed=false with an empty
// next plan, and Staged without a restart means the install did not
// converge. Staged is accepted only with a pending restart, whether it
// arrives via the top-level side-channel or the capability object.
func TestCapabilityUpdate_PostInstallTransitionalAndStaged(t *testing.T) {
	c := newCapTestClient(t)

	for _, state := range []string{"InstallPending", "UninstallPending"} {
		restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return capOK(t, capApplyData(state, false, false)), "", nil
		})
		_, err := c.Update(context.Background(), CapabilityInput{Name: capTestName})
		restore()
		if !IsCapabilityError(err, CapabilityErrorTransitionalState) {
			t.Errorf("update post-install %s: expected transitional_state, got %v", state, err)
			continue
		}
		if !strings.Contains(err.Error(), "capability update:") {
			t.Errorf("update post-install %s: error should carry op prefix, got: %v", state, err)
		}
	}

	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capOK(t, capApplyData("Staged", false, false)), "", nil
	})
	_, err := c.Update(context.Background(), CapabilityInput{Name: capTestName})
	restore()
	if !IsCapabilityError(err, CapabilityErrorInstallFailed) {
		t.Errorf("update Staged without restart: expected install_failed, got %v", err)
	}

	// Staged accepted when restart_pending arrives inside the capability
	// object (not only via the top-level side-channels).
	restore = stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		d := capApplyData("Staged", false, false)
		if capObj, ok := d["capability"].(map[string]any); ok {
			capObj["restart_pending"] = true
		}
		return capOK(t, d), "", nil
	})
	st, err := c.Update(context.Background(), CapabilityInput{Name: capTestName})
	restore()
	if err != nil {
		t.Fatalf("update Staged with restart pending in capability payload must be accepted, got %v", err)
	}
	if st == nil || st.InstallState != CapabilityInstallStateStaged || st.Installed || !st.RestartPending {
		t.Errorf("update Staged with restart in payload: unexpected state %+v", st)
	}
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestCapabilityDelete_HappyPath(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		d := capApplyData("NotPresent", true, false)
		d["removed"] = true
		return capOK(t, d), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Delete(context.Background(), capTestName)
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if st == nil || st.InstallState != CapabilityInstallStateNotPresent {
		t.Errorf("unexpected post-delete state: %+v", st)
	}
	if !st.RestartPending {
		t.Errorf("restart_needed side-channel must reach the caller: %+v", st)
	}
	if !strings.Contains(captured, "Invoke-CapabilityRemove -Name '"+capTestName+"'") {
		t.Errorf("delete script must invoke Invoke-CapabilityRemove with psQuote'd name")
	}
	if !strings.Contains(captured, "Remove-WindowsCapability") {
		t.Errorf("delete script must call Remove-WindowsCapability")
	}
	// The invocation line must not carry install-only switches.
	idx := strings.Index(captured, "Invoke-CapabilityRemove -Name")
	line := captured[idx:]
	if nl := strings.Index(line, "\n"); nl >= 0 {
		line = line[:nl]
	}
	for _, banned := range []string{"-Source", "-LimitAccess", "-Restart"} {
		if strings.Contains(line, banned) {
			t.Errorf("delete invocation must not pass %s: %q", banned, line)
		}
	}
}

// Removal must be verified: a post-remove Installed payload (whether the
// payload claims removed=true or a no-op removed=false) is a remove_failed
// error, never a silent destroy success that orphans the capability.
func TestCapabilityDelete_PostRemoveInstalledRemoveFailed(t *testing.T) {
	for _, removed := range []bool{true, false} {
		var captured string
		restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
			captured = script
			d := capApplyData("Installed", false, false)
			d["removed"] = removed
			return capOK(t, d), "", nil
		})
		c := newCapTestClient(t)
		_, err := c.Delete(context.Background(), capTestName)
		restore()
		if !IsCapabilityError(err, CapabilityErrorRemoveFailed) {
			t.Errorf("removed=%v still Installed: expected remove_failed, got %v", removed, err)
			continue
		}
		if !strings.Contains(err.Error(), "capability delete:") {
			t.Errorf("removed=%v: error should carry op prefix, got: %v", removed, err)
		}
		if !strings.Contains(captured, "post-check State=Installed") {
			t.Error("delete script must verify the post-remove state host-side")
		}
		if !strings.Contains(captured, "unexpected state") {
			t.Error("delete script must error on an unexpected pre-remove state, not no-op OK")
		}
	}
}

// A post-remove UninstallPending is a successful removal, not a
// transitional_state error: the Remove cmdlet succeeded and CBS settles
// the uninstall asynchronously (reported UninstallPending immediately
// after on GH windows-latest acceptance hosts). Mirrors windows_feature
// Uninstall / windows_language_pack Delete, which do not fail a
// pending-removal post-state. RestartPending is forced on the returned
// state so the provider emits its reboot-required warning even when the
// payload's own restart flags are false.
func TestCapabilityDelete_PostRemoveUninstallPendingAccepted(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		d := capApplyData("UninstallPending", false, false)
		d["removed"] = true
		return capOK(t, d), "", nil
	})
	c := newCapTestClient(t)
	st, err := c.Delete(context.Background(), capTestName)
	restore()
	if err != nil {
		t.Fatalf("post-remove UninstallPending must be an accepted removal, got %v", err)
	}
	if st == nil || st.InstallState != CapabilityInstallStateUninstallPending || st.Installed {
		t.Errorf("post-remove UninstallPending: unexpected state %+v", st)
	}
	if st == nil || !st.RestartPending {
		t.Errorf("post-remove UninstallPending: RestartPending must be forced for the provider warning side-channel: %+v", st)
	}
	if !strings.Contains(captured, "$postState -eq 'UninstallPending'") {
		t.Error("delete script must accept the post-remove UninstallPending state host-side")
	}
	if !strings.Contains(captured, "$pending = $true") {
		t.Error("delete script must force restart_pending on a post-remove UninstallPending host-side")
	}
	if !strings.Contains(captured, "$postState -eq 'InstallPending'") {
		t.Error("delete script must still refuse a racing InstallPending host-side")
	}
}

// A pre-check UninstallPending on a destroy retry (payload.Removed=false:
// this call did not initiate the removal, an earlier Remove did) is an
// idempotent success with RestartPending forced, not a transitional
// error — the destroy must converge while CBS settles the uninstall the
// previous attempt started.
func TestCapabilityDelete_PrecheckUninstallPendingAccepted(t *testing.T) {
	var captured string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		d := capApplyData("UninstallPending", false, false)
		d["removed"] = false
		return capOK(t, d), "", nil
	})
	c := newCapTestClient(t)
	st, err := c.Delete(context.Background(), capTestName)
	restore()
	if err != nil {
		t.Fatalf("pre-check UninstallPending retry must be an idempotent success, got %v", err)
	}
	if st == nil || st.InstallState != CapabilityInstallStateUninstallPending || st.Installed {
		t.Errorf("pre-check UninstallPending: unexpected state %+v", st)
	}
	if st == nil || !st.RestartPending {
		t.Errorf("pre-check UninstallPending: RestartPending must be forced for the provider warning side-channel: %+v", st)
	}
	if !strings.Contains(captured, "$state -eq 'UninstallPending'") {
		t.Error("delete script must accept a pre-check UninstallPending host-side instead of refusing to race CBS")
	}
	if !strings.Contains(captured, "restart_pending = $true; online = $true; removed = $false") {
		t.Error("delete script must emit restart_pending=$true with removed=$false on the pre-check UninstallPending path")
	}
}

// A post-remove InstallPending remains a retryable transitional_state
// error (unchanged): an install is racing the removal, so the destroy
// must fail visibly instead of succeeding while CBS is busy installing.
func TestCapabilityDelete_PostRemoveInstallPendingTransitional(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		d := capApplyData("InstallPending", false, false)
		d["removed"] = true
		return capOK(t, d), "", nil
	})
	c := newCapTestClient(t)
	_, err := c.Delete(context.Background(), capTestName)
	restore()
	if !IsCapabilityError(err, CapabilityErrorTransitionalState) {
		t.Errorf("post-remove InstallPending: expected transitional_state, got %v", err)
	}
	if !strings.Contains(err.Error(), "capability delete:") {
		t.Errorf("post-remove InstallPending: error should carry op prefix, got: %v", err)
	}
}

// Post-remove Staged is a successful removal only when the payload
// reports Removed=true (payload staged but no longer installed); a
// leftover Staged with Removed=false, an unexpected post-remove state,
// or a payload that still claims Installed with no install_state at all
// are all remove_failed errors — none may pass as a silent destroy.
func TestCapabilityDelete_PostRemoveStagedRemovedAndInvalidStates(t *testing.T) {
	c := newCapTestClient(t)

	// Staged + Removed=true: accepted, no longer installed.
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		d := capApplyData("Staged", false, false)
		d["removed"] = true
		if !strings.Contains(script, "left staged but no") && !strings.Contains(script, "post-remove") {
			t.Error("delete script should document the post-remove Staged acceptance")
		}
		return capOK(t, d), "", nil
	})
	st, err := c.Delete(context.Background(), capTestName)
	restore()
	if err != nil {
		t.Fatalf("Staged with Removed=true must be accepted, got %v", err)
	}
	if st == nil || st.InstallState != CapabilityInstallStateStaged || st.Installed {
		t.Errorf("Staged removed: unexpected state %+v", st)
	}

	// Staged + Removed=false (nothing was removed): remove_failed.
	restore = stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		d := capApplyData("Staged", false, false)
		d["removed"] = false
		return capOK(t, d), "", nil
	})
	_, err = c.Delete(context.Background(), capTestName)
	restore()
	if !IsCapabilityError(err, CapabilityErrorRemoveFailed) {
		t.Errorf("Staged with Removed=false: expected remove_failed, got %v", err)
	}

	// Unexpected post-remove state spelling: remove_failed even when the
	// payload claims Removed=true.
	restore = stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		d := capApplyData("BogusState", false, false)
		d["removed"] = true
		return capOK(t, d), "", nil
	})
	_, err = c.Delete(context.Background(), capTestName)
	restore()
	if !IsCapabilityError(err, CapabilityErrorRemoveFailed) {
		t.Errorf("unexpected post-remove state: expected remove_failed, got %v", err)
	}

	// Payload disagrees with itself: installed=true with an empty
	// install_state (kept verbatim by toCapabilityState) still counts as
	// still installed after Delete.
	restore = stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		d := capApplyData("", false, false)
		if capObj, ok := d["capability"].(map[string]any); ok {
			capObj["installed"] = true
		}
		d["removed"] = true
		return capOK(t, d), "", nil
	})
	_, err = c.Delete(context.Background(), capTestName)
	restore()
	if !IsCapabilityError(err, CapabilityErrorRemoveFailed) {
		t.Errorf("installed=true with empty install_state: expected remove_failed, got %v", err)
	}
}

func TestCapabilityDelete_NotFoundSwallowed(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capErr(t, "not_found", "no such capability"), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Delete(context.Background(), capTestName)
	if err != nil {
		t.Fatalf("Delete not_found must be a silent no-op, got %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state on not_found delete, got %+v", st)
	}
}

func TestCapabilityDelete_NullCapabilitySynthesisesNotPresent(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return capOK(t, map[string]any{
			"capability":      nil,
			"restart_needed":  false,
			"restart_pending": true,
			"online":          true,
			"removed":         false,
		}), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Delete(context.Background(), capTestName)
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if st == nil || st.Name != capTestName || st.InstallState != CapabilityInstallStateNotPresent {
		t.Errorf("unexpected synthesised state: %+v", st)
	}
	if !st.RestartPending {
		t.Error("pending-reboot probe must survive synthesis")
	}
}

func TestCapabilityDelete_NullDataSynthesisesNotPresent(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	st, err := c.Delete(context.Background(), capTestName)
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if st == nil || st.InstallState != CapabilityInstallStateNotPresent || st.RestartPending {
		t.Errorf("unexpected synthesised state: %+v", st)
	}
}

func TestCapabilityDelete_ErrorKinds(t *testing.T) {
	cases := []struct {
		kind string
		want CapabilityErrorKind
	}{
		{"remove_failed", CapabilityErrorRemoveFailed},
		{"transitional_state", CapabilityErrorTransitionalState},
		{"permission_denied", CapabilityErrorPermissionDenied},
		{"module_missing", CapabilityErrorModuleMissing},
	}
	for _, tc := range cases {
		restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return capErr(t, tc.kind, "remote failure"), "", nil
		})
		c := newCapTestClient(t)
		_, err := c.Delete(context.Background(), capTestName)
		restore()
		if !IsCapabilityError(err, tc.want) {
			t.Errorf("kind %s: expected %s, got %v", tc.kind, tc.want, err)
			continue
		}
		if !strings.Contains(err.Error(), "capability delete:") {
			t.Errorf("kind %s: error should carry op prefix, got: %v", tc.kind, err)
		}
	}
}

func TestCapabilityDelete_TransportError(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("connection refused")
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Delete(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("transport error must map to unknown, got %v", err)
	}
}

func TestCapabilityDelete_BadPayload(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":"oops"}` + "\n", "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	if _, err := c.Delete(context.Background(), capTestName); !IsCapabilityError(err, CapabilityErrorUnknown) {
		t.Errorf("expected unknown for bad payload, got %v", err)
	}
}

func TestCapabilityDelete_Timeout(t *testing.T) {
	restore := stubCapRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.DeadlineExceeded
	})
	defer restore()
	c := newCapTestClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(2 * time.Millisecond)
	if _, err := c.Delete(ctx, capTestName); !IsCapabilityError(err, CapabilityErrorTimeout) {
		t.Errorf("expected timeout, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Script invariants (persistent-session safety) across all operations
// -----------------------------------------------------------------------------

func TestCapabilityScripts_NoExitAndEnvelope(t *testing.T) {
	var scripts []string
	restore := stubCapRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		scripts = append(scripts, script)
		// Read wants a bare capability object; apply/delete want the
		// apply payload. Emit the apply payload: Read's unmarshal of it
		// into capabilityDataPayload yields a zero-ish name but no error,
		// which is fine for invariant capture.
		return capOK(t, capApplyData("Installed", false, false)), "", nil
	})
	defer restore()
	c := newCapTestClient(t)
	_, _ = c.Read(context.Background(), capTestName)
	_, _ = c.Create(context.Background(), CapabilityInput{Name: capTestName, Source: `C:\FoD`, LimitAccess: true})
	_, _ = c.Update(context.Background(), CapabilityInput{Name: capTestName})
	_, _ = c.Delete(context.Background(), capTestName)
	if len(scripts) != 4 {
		t.Fatalf("expected 4 captured scripts, got %d", len(scripts))
	}
	for i, s := range scripts {
		lower := strings.ToLower(s)
		if strings.Contains(lower, "\nexit ") || strings.Contains(lower, "\nexit\n") || strings.HasSuffix(lower, "\nexit") {
			t.Errorf("script %d must never invoke `exit` (kills the persistent session)", i)
		}
		if !strings.Contains(s, "Emit-OK") || !strings.Contains(s, "Emit-Err") {
			t.Errorf("script %d must embed the Emit-OK/Emit-Err envelope helpers", i)
		}
		if !strings.Contains(s, "Ensure-CapabilityCmdlets") {
			t.Errorf("script %d must guard the DISM cmdlets", i)
		}
		if !strings.Contains(s, "Get-WindowsCapability") {
			t.Errorf("script %d must call Get-WindowsCapability", i)
		}
		if !strings.Contains(s, "Classify-Capability") {
			t.Errorf("script %d must embed Classify-Capability", i)
		}
	}
}
