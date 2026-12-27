// Package winclient — unit tests for PowershellModuleClientImpl.
//
// These tests stub the package-level seam runPowershellModulePowerShell to
// inject scripted stdout/stderr/err triples. They never open a real SSH
// connection. Each Go-level operation makes exactly one envelope call; the
// engine/repository preflights, the adopt-already-present check and the
// post-install verification all run host-side inside that one script.
//
// Coverage targets:
//
//   - PowershellModuleError kinds/sentinels/Is/IsPowershellModuleError
//   - mapPowershellModuleKind (all known kinds + unknown fallback)
//   - PowershellModuleVersionsEqual (numeric per-component, prerelease)
//   - input validation (name/version/repository, ranges and injection
//     attempts rejected before any PS call) and normalization defaults
//   - Create/Update happy paths, pinned convergence failures (host payload
//     disagreeing with the pin), remote error-kind mapping incl. hint suffixes
//   - Read happy / found=false drift / remote not_found (nil,nil) / errors
//   - Delete happy / already-absent / still-present (remove_failed)
//   - transport error, timeout/cancel, missing/invalid envelope JSON,
//     malformed payload parsing
//   - PowerShell script-text invariants (AllUsers scope, trust flags,
//     classifier kinds, inbox exclusion, repository preflight ordering,
//     pinned installs forcing -Reinstall — F01 same-base cousin replace,
//     prerelease-pin gate before adoption/install — F05, PSResourceGet
//     "could not be installed from repository" classifier row — F06)
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func psmNewClient(t *testing.T) *PowershellModuleClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "winpsm01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewPowershellModuleClient(c)
}

// stubPowershellModuleRun replaces runPowershellModulePowerShell for the
// duration of a test and returns a restore closure.
func stubPowershellModuleRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runPowershellModulePowerShell
	runPowershellModulePowerShell = fn
	return func() { runPowershellModulePowerShell = prev }
}

func psmOKEnvelope(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok envelope: %v", err)
	}
	return string(b) + "\n"
}

func psmErrEnvelope(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("marshal err envelope: %v", err)
	}
	return string(b) + "\n"
}

// psmFoundData builds the Emit-OK payload for a present module. The host
// Name is always the test module: canonical-casing behaviour is exercised by
// varying the *input* name, not the payload. installed_version is the
// *full* version emitted host-side by ConvertTo-PSMData via
// Get-PSMFullVersion: on a real host PSResourceInfo.Version is numeric
// only (System.Version) and the prerelease label arrives separately in
// Prerelease/IsPrerelease, so a payload like "6.0.0-beta1" models the
// reconstructed Version + "-" + Prerelease string — never a raw
// [string]$Info.Version. The script-invariant tests pin that host-side
// reconstruction so these stubs cannot mask a missing Prerelease read.
func psmFoundData(repo, version, description string) map[string]any {
	return map[string]any{
		"found":             true,
		"name":              psmTestModule,
		"repository":        repo,
		"installed_version": version,
		"description":       description,
		"removed":           false,
	}
}

// psmNotFoundData builds the found=false payload (absent / drift / removed).
func psmNotFoundData(removed bool) map[string]any {
	return map[string]any{
		"found":             false,
		"name":              psmTestModule,
		"repository":        "",
		"installed_version": "",
		"description":       "",
		"removed":           removed,
	}
}

const psmTestModule = "Pester"

// psmStubCapturing stubs the runner to always reply with stdout (and a nil
// transport error; error-injecting cases stub runPowershellModulePowerShell
// directly) and records the last script plus the call count.
func psmStubCapturing(stdout string, lastScript *string, calls *int) func() {
	return stubPowershellModuleRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		*lastScript = script
		*calls++
		return stdout, "", nil
	})
}

// -----------------------------------------------------------------------------
// Constructors
// -----------------------------------------------------------------------------

func TestPowershellModuleConstructors(t *testing.T) {
	c, err := New(Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	impl := NewPowershellModuleClient(c)
	if impl == nil {
		t.Fatal("NewPowershellModuleClient returned nil")
	}
	if impl.c != c {
		t.Error("underlying client not stored")
	}
	alias := NewWindowsPowershellModuleClient(c)
	if alias == nil || alias.c != c {
		t.Error("NewWindowsPowershellModuleClient alias not wired to the same client")
	}
	var _ PowershellModuleClient = impl
	var _ PowershellModuleClient = alias
}

// -----------------------------------------------------------------------------
// PowershellModuleError type
// -----------------------------------------------------------------------------

func TestPowershellModuleErrorKindStrings(t *testing.T) {
	cases := map[PowershellModuleErrorKind]string{
		PowershellModuleErrorNotFound:            "not_found",
		PowershellModuleErrorVersionNotAvailable: "version_not_available",
		PowershellModuleErrorVersionNotConverged: "version_not_converged",
		PowershellModuleErrorRepositoryNotFound:  "repository_not_found",
		PowershellModuleErrorPermissionDenied:    "permission_denied",
		PowershellModuleErrorModuleMissing:       "module_missing",
		PowershellModuleErrorInstallFailed:       "install_failed",
		PowershellModuleErrorRemoveFailed:        "remove_failed",
		PowershellModuleErrorInvalidParameter:    "invalid_parameter",
		PowershellModuleErrorTimeout:             "timeout",
		PowershellModuleErrorUnknown:             "unknown",
	}
	for kind, want := range cases {
		if string(kind) != want {
			t.Errorf("kind string = %q, want %q", string(kind), want)
		}
	}
}

func TestPowershellModuleError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("transport failed")
	e := NewPowershellModuleError(PowershellModuleErrorPermissionDenied, "access denied", cause,
		map[string]string{"name": psmTestModule, "host": "winpsm01"})
	msg := e.Error()
	for _, want := range []string{"windows_powershell_module", "permission_denied", "access denied", "transport failed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() missing %q: %q", want, msg)
		}
	}
	if !errors.Is(e, cause) {
		t.Error("Unwrap should return the cause")
	}
	if e.Context["name"] != psmTestModule {
		t.Error("context not preserved")
	}

	e2 := NewPowershellModuleError(PowershellModuleErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("nil cause must not leak into Error(): %q", e2.Error())
	}
	if e2.Unwrap() != nil {
		t.Error("Unwrap with no cause should return nil")
	}
}

func TestPowershellModuleError_IsAndSentinels(t *testing.T) {
	cases := []struct {
		kind     PowershellModuleErrorKind
		sentinel *PowershellModuleError
	}{
		{PowershellModuleErrorNotFound, ErrPowershellModuleNotFound},
		{PowershellModuleErrorVersionNotAvailable, ErrPowershellModuleVersionNotAvailable},
		{PowershellModuleErrorVersionNotConverged, ErrPowershellModuleVersionNotConverged},
		{PowershellModuleErrorRepositoryNotFound, ErrPowershellModuleRepositoryNotFound},
		{PowershellModuleErrorPermissionDenied, ErrPowershellModulePermissionDenied},
		{PowershellModuleErrorModuleMissing, ErrPowershellModuleModuleMissing},
		{PowershellModuleErrorInstallFailed, ErrPowershellModuleInstallFailed},
		{PowershellModuleErrorRemoveFailed, ErrPowershellModuleRemoveFailed},
		{PowershellModuleErrorInvalidParameter, ErrPowershellModuleInvalidParameter},
		{PowershellModuleErrorTimeout, ErrPowershellModuleTimeout},
		{PowershellModuleErrorUnknown, ErrPowershellModuleUnknown},
	}
	for _, tc := range cases {
		e := NewPowershellModuleError(tc.kind, "test", nil, nil)
		if !errors.Is(e, tc.sentinel) {
			t.Errorf("errors.Is(%v, sentinel) should match by kind", tc.kind)
		}
		if !IsPowershellModuleError(e, tc.kind) {
			t.Errorf("IsPowershellModuleError(%v) should match", tc.kind)
		}
	}
	e := NewPowershellModuleError(PowershellModuleErrorNotFound, "x", nil, nil)
	if errors.Is(e, ErrPowershellModuleTimeout) {
		t.Error("errors.Is across kinds must not match")
	}
	if IsPowershellModuleError(e, PowershellModuleErrorTimeout) {
		t.Error("IsPowershellModuleError across kinds must not match")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against a plain error must be false")
	}
	if IsPowershellModuleError(errors.New("plain"), PowershellModuleErrorNotFound) {
		t.Error("plain error is not a PowershellModuleError")
	}
	if IsPowershellModuleError(nil, PowershellModuleErrorNotFound) {
		t.Error("nil error is not a PowershellModuleError")
	}
	// errors.As reaches the structured error through wrapping.
	wrapped := fmt.Errorf("powershell_module create: %w", e)
	var pe *PowershellModuleError
	if !errors.As(wrapped, &pe) || pe.Kind != PowershellModuleErrorNotFound {
		t.Errorf("errors.As through wrap failed: %v", wrapped)
	}
}

// -----------------------------------------------------------------------------
// mapPowershellModuleKind + VersionsEqual
// -----------------------------------------------------------------------------

func TestMapPowershellModuleKind(t *testing.T) {
	for _, kind := range []PowershellModuleErrorKind{
		PowershellModuleErrorNotFound,
		PowershellModuleErrorVersionNotAvailable,
		PowershellModuleErrorVersionNotConverged,
		PowershellModuleErrorRepositoryNotFound,
		PowershellModuleErrorPermissionDenied,
		PowershellModuleErrorModuleMissing,
		PowershellModuleErrorInstallFailed,
		PowershellModuleErrorRemoveFailed,
		PowershellModuleErrorInvalidParameter,
		PowershellModuleErrorTimeout,
		PowershellModuleErrorInsufficientDiskSpace,
	} {
		if got := mapPowershellModuleKind(string(kind)); got != kind {
			t.Errorf("mapPowershellModuleKind(%q) = %q, want passthrough", string(kind), string(got))
		}
	}
	for _, bad := range []string{"", "garbage_kind", "NOT_FOUND", "unknown"} {
		if got := mapPowershellModuleKind(bad); got != PowershellModuleErrorUnknown {
			t.Errorf("mapPowershellModuleKind(%q) = %q, want unknown", bad, string(got))
		}
	}
}

func TestPowershellModuleVersionsEqual(t *testing.T) {
	for _, tc := range []struct {
		pin, installed string
		want           bool
	}{
		{"5.5.0", "5.5.0", true},
		{"5.5", "5.5.0", true},
		{"5.5.0", "5.5", true},
		{"1.0.0-beta1", "1.0.0-beta1", true},
		{"1.0.0-beta1", "1.0.0-BETA1", true}, // prerelease remainder is case-insensitive (PS -ine)
		{"6.0.0-BETA1", "6.0.0-beta1", true},
		{"1.0-beta1", "1.0.0-BETA1", true}, // numeric-equal + case-insensitive remainder
		{"1.0.0-beta1+build", "1.0.0-beta1+build", true},
		{"5.5.0", "5.6.0", false},
		{"5.5.0", "5.5.1", false},
		{"5.5.0", "5.5.0.1", false},
		{"1.0.0-beta1", "1.0.0", false},
		{"1.0.0", "1.0.0-beta1", false},
		{"1.0.0-beta1", "1.0.0-beta2", false},
		{"", "", true},
	} {
		if got := PowershellModuleVersionsEqual(tc.pin, tc.installed); got != tc.want {
			t.Errorf("PowershellModuleVersionsEqual(%q, %q) = %v, want %v", tc.pin, tc.installed, got, tc.want)
		}
	}
}

// -----------------------------------------------------------------------------
// Validation + normalization (no PS call on rejection)
// -----------------------------------------------------------------------------

func TestPowershellModuleNormalizeInput(t *testing.T) {
	in := normalizePowershellModuleInput(PowershellModuleInput{
		Name: "  Pester ", Version: " 5.5.0 ", Repository: "  ",
	})
	if in.Name != "Pester" || in.Version != "5.5.0" || in.Repository != "PSGallery" {
		t.Errorf("normalized = %+v, want trimmed + PSGallery default", in)
	}
	in2 := normalizePowershellModuleInput(PowershellModuleInput{Name: "Pester", Repository: "MyRepo"})
	if in2.Repository != "MyRepo" {
		t.Errorf("explicit repository must be preserved: %+v", in2)
	}
}

func TestPowershellModuleValidation_RejectsBeforePSCall(t *testing.T) {
	cases := []struct {
		name  string
		input PowershellModuleInput
	}{
		{"empty name", PowershellModuleInput{Name: ""}},
		{"blank name", PowershellModuleInput{Name: "   "}},
		{"leading hyphen", PowershellModuleInput{Name: "-Pester"}},
		{"leading dot", PowershellModuleInput{Name: ".Pester"}},
		{"space in name", PowershellModuleInput{Name: "Pes ter"}},
		{"slash in name", PowershellModuleInput{Name: "Pes/ter"}},
		{"backslash in name", PowershellModuleInput{Name: `Pes\ter`}},
		{"wildcard name", PowershellModuleInput{Name: "Pes*"}},
		{"dollar name", PowershellModuleInput{Name: "Pes$ter"}},
		{"subexpression name", PowershellModuleInput{Name: "Pes$(evil)"}},
		{"backtick name", PowershellModuleInput{Name: "Pes`ter"}},
		{"quote name", PowershellModuleInput{Name: "Pes'ter"}},
		{"semicolon name", PowershellModuleInput{Name: "Pester;evil"}},
		{"colon name", PowershellModuleInput{Name: "Pester:5.5.0"}},
		{"name too long", PowershellModuleInput{Name: strings.Repeat("a", 257)}},
		{"version range", PowershellModuleInput{Name: "Pester", Version: "[1.0,2.0)"}},
		{"version wildcard", PowershellModuleInput{Name: "Pester", Version: "5.*"}},
		{"version star", PowershellModuleInput{Name: "Pester", Version: "*"}},
		{"version comma", PowershellModuleInput{Name: "Pester", Version: "5.5.0,5.6.0"}},
		{"version space", PowershellModuleInput{Name: "Pester", Version: "5.5 beta"}},
		{"version leading hyphen", PowershellModuleInput{Name: "Pester", Version: "-5.5.0"}},
		{"version v-prefixed", PowershellModuleInput{Name: "Pester", Version: "v1.2.3"}},
		{"version v2 letter head", PowershellModuleInput{Name: "Pester", Version: "v2"}},
		{"version letter-only head", PowershellModuleInput{Name: "Pester", Version: "abc"}},
		{"version too long", PowershellModuleInput{Name: "Pester", Version: strings.Repeat("1", 129)}},
		{"repo space", PowershellModuleInput{Name: "Pester", Repository: "My Repo"}},
		{"repo slash", PowershellModuleInput{Name: "Pester", Repository: "a/b"}},
		{"repo leading hyphen", PowershellModuleInput{Name: "Pester", Repository: "-PSGallery"}},
		{"repo too long", PowershellModuleInput{Name: "Pester", Repository: strings.Repeat("r", 129)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmOKEnvelope(t, psmFoundData("PSGallery", "5.5.0", "")), &script, &calls)()

			if _, err := pm.Create(context.Background(), tc.input); !IsPowershellModuleError(err, PowershellModuleErrorInvalidParameter) {
				t.Errorf("Create err = %v, want invalid_parameter", err)
			}
			if _, err := pm.Update(context.Background(), tc.input); !IsPowershellModuleError(err, PowershellModuleErrorInvalidParameter) {
				t.Errorf("Update err = %v, want invalid_parameter", err)
			}
			if err := pm.Delete(context.Background(), tc.input); !IsPowershellModuleError(err, PowershellModuleErrorInvalidParameter) {
				t.Errorf("Delete err = %v, want invalid_parameter", err)
			}
			if calls != 0 {
				t.Errorf("invalid input must never reach PowerShell, calls = %d", calls)
			}
		})
	}
}

func TestPowershellModuleValidation_AcceptsEdgeForms(t *testing.T) {
	for _, tc := range []PowershellModuleInput{
		{Name: "A"},
		{Name: "Pester"},
		{Name: "My.Module-1_2"},
		{Name: strings.Repeat("a", 256)},
		{Name: "Pester", Version: "1.0.0-beta1"},
		{Name: "Pester", Version: "1.0.0-beta.1+build.5"},
		{Name: "Pester", Repository: "My_Repo-1.local"},
		{Name: "Pester", Repository: strings.Repeat("r", 128)},
	} {
		if err := validatePowershellModuleInput(normalizePowershellModuleInput(tc)); err != nil {
			t.Errorf("input %+v must be valid, got %v", tc, err)
		}
	}
	// Read validation skips the repository check entirely.
	if err := validatePowershellModuleNameVersion("Pester", "", "!!!not a repo!!!", false); err != nil {
		t.Errorf("Read-path validation must ignore repository, got %v", err)
	}
	if err := validatePowershellModuleNameVersion("Pester", "[1.0,2.0)", "", false); !IsPowershellModuleError(err, PowershellModuleErrorInvalidParameter) {
		t.Errorf("Read-path version range must be invalid_parameter, got %v", err)
	}
}

func TestPowershellModuleRead_ValidationBeforePSCall(t *testing.T) {
	pm := psmNewClient(t)
	calls := 0
	var script string
	defer psmStubCapturing(psmOKEnvelope(t, psmFoundData("", "5.5.0", "")), &script, &calls)()

	for _, tc := range [][2]string{
		{"", ""},
		{"Bad Name", ""},
		{"Pester", "[1.0,2.0)"},
		{"Pester", "5.*"},
		{"Pester", "v1.2.3"},
		{"Pester", "abc"},
	} {
		if _, err := pm.Read(context.Background(), tc[0], tc[1]); !IsPowershellModuleError(err, PowershellModuleErrorInvalidParameter) {
			t.Errorf("Read(%q,%q) err = %v, want invalid_parameter", tc[0], tc[1], err)
		}
	}
	if calls != 0 {
		t.Errorf("invalid Read must not reach PowerShell, calls = %d", calls)
	}
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

func TestPowershellModuleCreate_HappyPathUnpinned(t *testing.T) {
	pm := psmNewClient(t)
	calls := 0
	var script string
	defer psmStubCapturing(psmOKEnvelope(t, psmFoundData("PSGallery", "5.5.0", "Pester testing framework")), &script, &calls)()

	st, err := pm.Create(context.Background(), PowershellModuleInput{Name: "PESTER"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want exactly 1 envelope call", calls)
	}
	if st.Name != "Pester" {
		t.Errorf("canonical host casing must win, Name = %q", st.Name)
	}
	if st.Repository != "PSGallery" || st.InstalledVersion != "5.5.0" || st.Description != "Pester testing framework" {
		t.Errorf("state = %+v", st)
	}
	for _, want := range []string{
		"if (Ensure-PowerShellModuleEngine) { Invoke-PSMCreate",
		"-Name 'PESTER'", "-Pin ''", "-Repo 'PSGallery'", "-Pre:$false",
		"Install-PSResource", "Scope = 'AllUsers'", "TrustRepository", "AcceptLicense", "Confirm = $false",
		"Get-PSResourceRepository", "Get-InstalledPSResource",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q", want)
		}
	}
}

func TestPowershellModuleCreate_HappyPathPinnedAndPrerelease(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   PowershellModuleInput
		data    map[string]any
		wantFoo []string
	}{
		{
			name:  "pinned exact",
			input: PowershellModuleInput{Name: "Pester", Version: "5.5.0", Repository: "MyRepo"},
			data:  psmFoundData("MyRepo", "5.5.0", ""),
		},
		{
			name:  "pinned numeric-equal (5.5 vs 5.5.0)",
			input: PowershellModuleInput{Name: "Pester", Version: "5.5"},
			data:  psmFoundData("PSGallery", "5.5.0", ""),
		},
		{
			name:    "prerelease pin with allow",
			input:   PowershellModuleInput{Name: "Pester", Version: "6.0.0-beta1", AllowPrerelease: true},
			data:    psmFoundData("PSGallery", "6.0.0-beta1", ""),
			wantFoo: []string{"-Pre:$true", "-Pin '6.0.0-beta1'"},
		},
		{
			// Host payload is the full reconstructed version (numeric
			// Version 6.0.0 + Prerelease label); pin casing may differ.
			name:    "prerelease pin case-insensitive remainder",
			input:   PowershellModuleInput{Name: "Pester", Version: "6.0.0-BETA1", AllowPrerelease: true},
			data:    psmFoundData("PSGallery", "6.0.0-beta1", ""),
			wantFoo: []string{"-Pre:$true", "-Pin '6.0.0-BETA1'"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmOKEnvelope(t, tc.data), &script, &calls)()

			st, err := pm.Create(context.Background(), tc.input)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if st.InstalledVersion == "" {
				t.Error("expected installed version from payload")
			}
			for _, want := range tc.wantFoo {
				if !strings.Contains(script, want) {
					t.Errorf("script missing %q", want)
				}
			}
		})
	}
}

func TestPowershellModuleCreate_NotConverged(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   PowershellModuleInput
		data    any
		want    PowershellModuleErrorKind
		wantCtx string
	}{
		{
			name:    "pinned different version present",
			input:   PowershellModuleInput{Name: "Pester", Version: "5.6.0"},
			data:    psmFoundData("PSGallery", "5.5.0", ""),
			want:    PowershellModuleErrorVersionNotConverged,
			wantCtx: "desired_version",
		},
		{
			name:    "pinned found=false",
			input:   PowershellModuleInput{Name: "Pester", Version: "5.6.0"},
			data:    psmNotFoundData(false),
			want:    PowershellModuleErrorVersionNotConverged,
			wantCtx: "desired_version",
		},
		{
			name:    "pinned empty installed version",
			input:   PowershellModuleInput{Name: "Pester", Version: "5.6.0"},
			data:    psmFoundData("PSGallery", "", ""),
			want:    PowershellModuleErrorVersionNotConverged,
			wantCtx: "desired_version",
		},
		{
			name:  "unpinned found=false is install_failed",
			input: PowershellModuleInput{Name: "Pester"},
			data:  psmNotFoundData(false),
			want:  PowershellModuleErrorInstallFailed,
		},
		{
			name:    "unpinned null data is install_failed",
			input:   PowershellModuleInput{Name: "Pester"},
			data:    nil,
			want:    PowershellModuleErrorInstallFailed,
			wantCtx: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmOKEnvelope(t, tc.data), &script, &calls)()

			st, err := pm.Create(context.Background(), tc.input)
			if err == nil {
				t.Fatal("expected convergence failure, got success")
			}
			if st != nil {
				t.Errorf("no state may be returned on non-convergence, got %+v", st)
			}
			if !IsPowershellModuleError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
			if !errors.Is(err, psmSentinelFor(tc.want)) {
				t.Errorf("errors.Is sentinel mismatch for %v", err)
			}
			if tc.wantCtx != "" {
				var pe *PowershellModuleError
				if !errors.As(err, &pe) || pe.Context[tc.wantCtx] != tc.input.Version {
					t.Errorf("context[%q] missing/wrong in %v", tc.wantCtx, err)
				}
			}
		})
	}
}

// psmSentinelFor maps a kind to its sentinel for errors.Is assertions.
func psmSentinelFor(k PowershellModuleErrorKind) error {
	switch k {
	case PowershellModuleErrorVersionNotConverged:
		return ErrPowershellModuleVersionNotConverged
	case PowershellModuleErrorInstallFailed:
		return ErrPowershellModuleInstallFailed
	default:
		return errors.New(string(k))
	}
}

func TestPowershellModuleCreate_RemoteErrorKinds(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		want    PowershellModuleErrorKind
		hintSub string
	}{
		{"repository_not_found", PowershellModuleErrorRepositoryNotFound, "already be registered"},
		{"module_missing", PowershellModuleErrorModuleMissing, "PowerShell 7.4+"},
		{"permission_denied", PowershellModuleErrorPermissionDenied, "Local Administrator"},
		{"version_not_available", PowershellModuleErrorVersionNotAvailable, ""},
		{"install_failed", PowershellModuleErrorInstallFailed, ""},
		{"invalid_parameter", PowershellModuleErrorInvalidParameter, ""},
		{"not_found", PowershellModuleErrorNotFound, ""},
		{"bogus_kind", PowershellModuleErrorUnknown, ""},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmErrEnvelope(t, tc.kind, "remote said no"), &script, &calls)()

			_, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester", Version: "5.5.0"})
			if err == nil {
				t.Fatal("expected error")
			}
			if !IsPowershellModuleError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
			if tc.hintSub != "" && !strings.Contains(err.Error(), tc.hintSub) {
				t.Errorf("err %q missing hint %q", err.Error(), tc.hintSub)
			}
			if !strings.Contains(err.Error(), "remote said no") {
				t.Errorf("remote message lost: %q", err.Error())
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

func TestPowershellModuleUpdate_HappyPaths(t *testing.T) {
	for _, tc := range []struct {
		name     string
		input    PowershellModuleInput
		version  string
		wantCall []string
	}{
		{
			name:     "pinned change",
			input:    PowershellModuleInput{Name: "Pester", Version: "5.6.0"},
			version:  "5.6.0",
			wantCall: []string{"Invoke-PSMUpdate", "-Pin '5.6.0'"},
		},
		{
			name:     "pin cleared (unpinned reinstall latest)",
			input:    PowershellModuleInput{Name: "Pester"},
			version:  "5.7.0",
			wantCall: []string{"Invoke-PSMUpdate", "-Pin ''"},
		},
		{
			name:     "prerelease allowed",
			input:    PowershellModuleInput{Name: "Pester", Version: "6.0.0-beta1", AllowPrerelease: true},
			version:  "6.0.0-beta1",
			wantCall: []string{"-Pre:$true"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			data := psmFoundData("PSGallery", tc.version, "desc")
			defer psmStubCapturing(psmOKEnvelope(t, data), &script, &calls)()

			st, err := pm.Update(context.Background(), tc.input)
			if err != nil {
				t.Fatalf("Update: %v", err)
			}
			if st.InstalledVersion != tc.version {
				t.Errorf("InstalledVersion = %q", st.InstalledVersion)
			}
			for _, want := range tc.wantCall {
				if !strings.Contains(script, want) {
					t.Errorf("script missing %q", want)
				}
			}
		})
	}
}

func TestPowershellModuleUpdate_NotConvergedAndRemoteErrors(t *testing.T) {
	pm := psmNewClient(t)
	calls := 0
	var script string
	defer psmStubCapturing(psmOKEnvelope(t, psmFoundData("PSGallery", "5.5.0", "")), &script, &calls)()
	_, err := pm.Update(context.Background(), PowershellModuleInput{Name: "Pester", Version: "9.9.9"})
	if !IsPowershellModuleError(err, PowershellModuleErrorVersionNotConverged) {
		t.Errorf("err = %v, want version_not_converged", err)
	}

	pm2 := psmNewClient(t)
	calls2 := 0
	var script2 string
	defer psmStubCapturing(psmErrEnvelope(t, "version_not_available", "no such version"), &script2, &calls2)()
	_, err = pm2.Update(context.Background(), PowershellModuleInput{Name: "Pester", Version: "9.9.9"})
	if !IsPowershellModuleError(err, PowershellModuleErrorVersionNotAvailable) {
		t.Errorf("err = %v, want version_not_available", err)
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestPowershellModuleRead_HappyPaths(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		wantPin string
	}{
		{"unpinned", "", "-Pin ''"},
		{"pinned", "5.5.0", "-Pin '5.5.0'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmOKEnvelope(t, psmFoundData("", "5.5.0", "desc")), &script, &calls)()

			st, err := pm.Read(context.Background(), "pester", tc.version)
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if st == nil || st.Name != "Pester" || st.InstalledVersion != "5.5.0" || st.Description != "desc" {
				t.Errorf("state = %+v", st)
			}
			if st.Repository != "" {
				t.Errorf("Read repository is payload echo (config-echoed upstream), got %q", st.Repository)
			}
			for _, want := range []string{"Invoke-PSMRead", "-Name 'pester'", tc.wantPin, "Get-InstalledPSResource", "Scope AllUsers"} {
				if !strings.Contains(script, want) {
					t.Errorf("script missing %q", want)
				}
			}
		})
	}
}

func TestPowershellModuleRead_AbsentIsNilNil(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stdout string
	}{
		{"found=false drift", psmOKEnvelope(t, psmNotFoundData(false))},
		{"data null", psmOKEnvelope(t, nil)},
		{"remote not_found", psmErrEnvelope(t, "not_found", "No match was found")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(tc.stdout, &script, &calls)()

			st, err := pm.Read(context.Background(), "Pester", "")
			if err != nil {
				t.Fatalf("absent Read must be (nil,nil), got err %v", err)
			}
			if st != nil {
				t.Errorf("absent Read must return nil state, got %+v", st)
			}
		})
	}
}

func TestPowershellModuleRead_RemoteErrorsSurface(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want PowershellModuleErrorKind
	}{
		{"module_missing", PowershellModuleErrorModuleMissing},
		{"permission_denied", PowershellModuleErrorPermissionDenied},
		{"unknown", PowershellModuleErrorUnknown},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmErrEnvelope(t, tc.kind, "boom"), &script, &calls)()

			st, err := pm.Read(context.Background(), "Pester", "")
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if st != nil {
				t.Errorf("state must be nil on error, got %+v", st)
			}
			if !IsPowershellModuleError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestPowershellModuleDelete_HappyAndAbsent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		data    map[string]any
	}{
		{"removed pinned", "5.5.0", psmNotFoundData(true)},
		{"already absent unpinned", "", psmNotFoundData(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmOKEnvelope(t, tc.data), &script, &calls)()

			err := pm.Delete(context.Background(), PowershellModuleInput{Name: "Pester", Version: tc.version})
			if err != nil {
				t.Fatalf("Delete: %v", err)
			}
			if calls != 1 {
				t.Fatalf("calls = %d, want 1", calls)
			}
			for _, want := range []string{"Invoke-PSMDeleteEntry", "-Name 'Pester'", "Uninstall-PSResource"} {
				if !strings.Contains(script, want) {
					t.Errorf("script missing %q", want)
				}
			}
			// Delete must NOT be wrapped in the engine guard: a missing
			// engine on an absent module is still a successful delete.
			if strings.Contains(script, "Invoke-PSMDeleteEntry -Name") && strings.Contains(script, "if (Ensure-PowerShellModuleEngine) { Invoke-PSMDelete") {
				t.Error("delete entry must not sit behind Ensure-PowerShellModuleEngine")
			}
		})
	}
}

func TestPowershellModuleDelete_RemoteNotFoundSwallowed(t *testing.T) {
	pm := psmNewClient(t)
	calls := 0
	var script string
	defer psmStubCapturing(psmErrEnvelope(t, "not_found", "no match"), &script, &calls)()

	if err := pm.Delete(context.Background(), PowershellModuleInput{Name: "Pester"}); err != nil {
		t.Fatalf("remote not_found on Delete must be success, got %v", err)
	}
}

func TestPowershellModuleDelete_StillPresentAndRemoteErrors(t *testing.T) {
	// Payload still reports found=true after the call: remove_failed.
	pm := psmNewClient(t)
	calls := 0
	var script string
	defer psmStubCapturing(psmOKEnvelope(t, psmFoundData("", "5.5.0", "")), &script, &calls)()
	if err := pm.Delete(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorRemoveFailed) {
		t.Errorf("still-present err = %v, want remove_failed", err)
	}

	for _, tc := range []struct {
		kind string
		want PowershellModuleErrorKind
	}{
		{"remove_failed", PowershellModuleErrorRemoveFailed},
		{"module_missing", PowershellModuleErrorModuleMissing},
		{"permission_denied", PowershellModuleErrorPermissionDenied},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmErrEnvelope(t, tc.kind, "cannot remove"), &script, &calls)()
			if err := pm.Delete(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Transport / timeout / malformed output (shared across ops via Create+Read)
// -----------------------------------------------------------------------------

func TestPowershellModuleTransportAndTimeoutErrors(t *testing.T) {
	t.Run("transport error maps to unknown", func(t *testing.T) {
		pm := psmNewClient(t)
		defer stubPowershellModuleRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "connection refused", errors.New("dial error")
		})()
		if _, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorUnknown) {
			t.Errorf("err = %v, want unknown", err)
		}
		if err := pm.Delete(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorUnknown) {
			t.Errorf("delete err = %v, want unknown", err)
		}
	})

	t.Run("deadline exceeded maps to timeout", func(t *testing.T) {
		pm := psmNewClient(t)
		defer stubPowershellModuleRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "", context.DeadlineExceeded
		})()
		if _, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorTimeout) {
			t.Errorf("err = %v, want timeout", err)
		}
	})

	t.Run("cancelled context maps to timeout", func(t *testing.T) {
		pm := psmNewClient(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		defer stubPowershellModuleRun(func(inner context.Context, _ *Client, _ string) (string, string, error) {
			return "", "", inner.Err()
		})()
		if _, err := pm.Read(ctx, "Pester", ""); !IsPowershellModuleError(err, PowershellModuleErrorTimeout) {
			t.Errorf("err = %v, want timeout", err)
		}
	})

	t.Run("envelope wins over transport error", func(t *testing.T) {
		pm := psmNewClient(t)
		defer stubPowershellModuleRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return psmErrEnvelope(t, "permission_denied", "denied by host"), "", errors.New("exit status 1")
		})()
		if _, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorPermissionDenied) {
			t.Errorf("err = %v, want permission_denied (envelope wins over nonzero exit)", err)
		}
	})
}

func TestPowershellModuleMalformedOutput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stdout string
	}{
		{"no JSON at all", "just some noise\n"},
		{"invalid JSON envelope", "{not valid json}\n"},
		{"empty stdout", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(tc.stdout, &script, &calls)()
			if _, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorUnknown) {
				t.Errorf("err = %v, want unknown", err)
			}
		})
	}

	t.Run("malformed payload data", func(t *testing.T) {
		pm := psmNewClient(t)
		calls := 0
		var script string
		// found is a string, not a bool: payload unmarshal must fail.
		defer psmStubCapturing(psmOKEnvelope(t, map[string]any{"found": "yes", "name": "Pester"}), &script, &calls)()
		if _, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorUnknown) {
			t.Errorf("err = %v, want unknown", err)
		}
		if _, err := pm.Read(context.Background(), "Pester", ""); !IsPowershellModuleError(err, PowershellModuleErrorUnknown) {
			t.Errorf("read err = %v, want unknown", err)
		}
		if err := pm.Delete(context.Background(), PowershellModuleInput{Name: "Pester"}); !IsPowershellModuleError(err, PowershellModuleErrorUnknown) {
			t.Errorf("delete err = %v, want unknown", err)
		}
	})
}

// -----------------------------------------------------------------------------
// Pure helpers: payload parsing, state projection, convergence check
// -----------------------------------------------------------------------------

func TestParsePowershellModulePayload(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp *powershellModulePSResponse
	}{
		{"nil response", nil},
		{"empty data", &powershellModulePSResponse{OK: true}},
		{"null data", &powershellModulePSResponse{OK: true, Data: json.RawMessage("null")}},
	} {
		p, err := parsePowershellModulePayload(tc.resp)
		if err != nil {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if p == nil || p.Found {
			t.Errorf("%s: payload = %+v, want found=false", tc.name, p)
		}
	}

	p, err := parsePowershellModulePayload(&powershellModulePSResponse{
		OK:   true,
		Data: json.RawMessage(`{"found":true,"name":"Pester","repository":"PSGallery","installed_version":"5.5.0","description":"d","removed":true}`),
	})
	if err != nil {
		t.Fatalf("valid payload: %v", err)
	}
	if !p.Found || p.Name != "Pester" || p.Repository != "PSGallery" || p.InstalledVersion != "5.5.0" || p.Description != "d" || !p.Removed {
		t.Errorf("payload = %+v", p)
	}

	_, err = parsePowershellModulePayload(&powershellModulePSResponse{OK: true, Data: json.RawMessage(`{broken`)})
	if !IsPowershellModuleError(err, PowershellModuleErrorUnknown) {
		t.Errorf("invalid JSON err = %v, want unknown", err)
	}
}

func TestStateFromPowershellModulePayload(t *testing.T) {
	p := &powershellModuleDataPayload{Name: "", Repository: "PayloadRepo", InstalledVersion: "1.0", Description: "d"}
	st := stateFromPowershellModulePayload(p, "Fallback", "EffectiveRepo")
	if st.Name != "Fallback" {
		t.Errorf("empty payload name must fall back, got %q", st.Name)
	}
	if st.Repository != "EffectiveRepo" {
		t.Errorf("effective repository must win over payload echo, got %q", st.Repository)
	}
	st2 := stateFromPowershellModulePayload(p, "Fallback", "")
	if st2.Repository != "PayloadRepo" {
		t.Errorf("empty effective repository must fall back to payload, got %q", st2.Repository)
	}
}

func TestCheckPowershellModuleConverged(t *testing.T) {
	unpinned := PowershellModuleInput{Name: "Pester", Repository: "PSGallery"}
	pinned := PowershellModuleInput{Name: "Pester", Version: "5.5", Repository: "PSGallery"}
	okState := &PowershellModuleState{Name: "Pester", InstalledVersion: "5.5.0"}

	if err := checkPowershellModuleConverged("create", unpinned, okState, true); err != nil {
		t.Errorf("unpinned present must converge: %v", err)
	}
	if err := checkPowershellModuleConverged("update", pinned, okState, true); err != nil {
		t.Errorf("pinned numeric-equal must converge: %v", err)
	}
	// Pinned prerelease: installed_version is the full reconstructed
	// version (Version + Prerelease) and the label comparison is
	// case-insensitive, matching host-side Test-PSMVersionEqual (-ine).
	pinnedPre := PowershellModuleInput{Name: "Pester", Version: "6.0.0-BETA1", Repository: "PSGallery"}
	preState := &PowershellModuleState{Name: "Pester", InstalledVersion: "6.0.0-beta1"}
	if err := checkPowershellModuleConverged("create", pinnedPre, preState, true); err != nil {
		t.Errorf("pinned prerelease (case-insensitive label) must converge: %v", err)
	}
	if err := checkPowershellModuleConverged("create", pinnedPre, &PowershellModuleState{Name: "Pester", InstalledVersion: "6.0.0"}, true); !IsPowershellModuleError(err, PowershellModuleErrorVersionNotConverged) {
		t.Errorf("prerelease pin against release must not converge: %v", err)
	}

	for _, tc := range []struct {
		name  string
		input PowershellModuleInput
		st    *PowershellModuleState
		found bool
		want  PowershellModuleErrorKind
	}{
		{"pinned mismatch", pinned, &PowershellModuleState{InstalledVersion: "5.6.0"}, true, PowershellModuleErrorVersionNotConverged},
		{"pinned nil state", pinned, nil, true, PowershellModuleErrorVersionNotConverged},
		{"pinned not found", pinned, okState, false, PowershellModuleErrorVersionNotConverged},
		{"unpinned not found", unpinned, okState, false, PowershellModuleErrorInstallFailed},
		{"unpinned nil state", unpinned, nil, false, PowershellModuleErrorInstallFailed},
		{"unpinned empty version", unpinned, &PowershellModuleState{}, true, PowershellModuleErrorInstallFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkPowershellModuleConverged("create", tc.input, tc.st, tc.found)
			if !IsPowershellModuleError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
		})
	}
}

// F01: a pinned Create/Update that reaches the install path (exact pin
// absent host-side) must invoke Install-PSResource with -Reinstall, so a
// same-numeric-base cousin (6.1.0-rc1 present, pinning stable 6.1.0 — or
// the symmetric stable -> prerelease transition) is replaced instead of
// the cmdlet warning "already installed" and no-opping, which the
// post-install check then reported as install_failed. The exact-pin
// presence check preceding the install is what makes forcing safe: an
// already-present exact pin is adopted without any install.
func TestPowershellModulePinnedInstallUsesReinstall_F01(t *testing.T) {
	installCall := "Invoke-PSMInstall $Name $Pin $Repo $Pre $true"
	for _, tc := range []struct {
		name    string
		op      func(pm *PowershellModuleClientImpl) error
		version string
		body    string
	}{
		{
			name: "create stable pin over prerelease cousin",
			op: func(pm *PowershellModuleClientImpl) error {
				_, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester", Version: "6.1.0"})
				return err
			},
			version: "6.1.0",
			body:    psPowershellModuleCreateBody,
		},
		{
			name: "update prerelease pin to stable pin same base",
			op: func(pm *PowershellModuleClientImpl) error {
				_, err := pm.Update(context.Background(), PowershellModuleInput{Name: "Pester", Version: "6.1.0"})
				return err
			},
			version: "6.1.0",
			body:    psPowershellModuleUpdateBody,
		},
		{
			name: "update stable pin to prerelease pin same base",
			op: func(pm *PowershellModuleClientImpl) error {
				_, err := pm.Update(context.Background(), PowershellModuleInput{Name: "Pester", Version: "6.1.0-rc1", AllowPrerelease: true})
				return err
			},
			version: "6.1.0-rc1",
			body:    psPowershellModuleUpdateBody,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmOKEnvelope(t, psmFoundData("PSGallery", tc.version, "")), &script, &calls)()

			if err := tc.op(pm); err != nil {
				t.Fatalf("op: %v", err)
			}
			if calls != 1 {
				t.Fatalf("calls = %d, want exactly 1 envelope call", calls)
			}
			if strings.Contains(script, "Invoke-PSMInstall $Name $Pin $Repo $Pre $false") {
				t.Error("pinned install must not pass $false for -Reinstall (F01)")
			}
			if !strings.Contains(script, installCall) {
				t.Errorf("script missing forced-reinstall install call %q", installCall)
			}
			if !strings.Contains(script, "$params['Reinstall'] = $true") {
				t.Error("Invoke-PSMInstall must forward -Reinstall to Install-PSResource")
			}
			// The exact-pin presence check must precede the install call:
			// forcing -Reinstall is only correct once the exact pin is
			// known absent (so a present exact pin is adopted, not
			// reinstalled, and a same-base cousin is the only thing the
			// reinstall can replace). Scope the ordering to the
			// Create/Update body, not the full captured script: the
			// prepended header already contains the presence-check
			// string inside Emit-PSMPostInstall, before either body,
			// so a full-script Index comparison would pass vacuously
			// even with the body's install moved ahead of its check.
			checkIdx := strings.Index(tc.body, "Get-PSMManagedInstalled $Name $Pin")
			installIdx := strings.Index(tc.body, installCall)
			if checkIdx < 0 || installIdx < 0 || checkIdx > installIdx {
				t.Errorf("exact-pin presence check must run before the forced-reinstall install in the operation body (check idx %d, install idx %d)", checkIdx, installIdx)
			}
		})
	}
}

// F05: a prerelease-looking pin ('-' in the version) with
// allow_prerelease=false must be rejected host-side as
// version_not_available (with the allow_prerelease hint, phase=install)
// before any adoption (Get-PSMManagedInstalled / adopt Emit-OK) or install
// (Invoke-PSMInstall), in both Create and Update. An explicit prerelease
// -Version bypasses PSResourceGet's prerelease filter, so merely omitting
// -Prerelease does not enforce the gate; and a pre-seeded prerelease pin
// (adoption leg, or an allow_prerelease true->false toggle on Update) must
// not be silently adopted either. The repository preflight keep its
// existing first position, so repository_not_found still wins over the
// gate when the repository is not registered.
func TestPowershellModulePrereleaseGateBeforeAdoption_F05(t *testing.T) {
	gate := "if (-not [string]::IsNullOrWhiteSpace($Pin) -and ($Pin -match '-') -and (-not $Pre)) {"
	for _, tc := range []struct {
		name string
		body string
	}{
		{"create", psPowershellModuleCreateBody},
		{"update", psPowershellModuleUpdateBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n := strings.Count(tc.body, gate); n != 1 {
				t.Fatalf("prerelease gate must appear exactly once in the %s body, got %d", tc.name, n)
			}
			for _, want := range []string{
				"Emit-Err 'version_not_available'",
				"looks like a prerelease but allow_prerelease is false",
				"Hint: pinned version '",
				"looks like a prerelease; set allow_prerelease = true to install it",
				"desired_version = $Pin",
				"phase = 'install'",
			} {
				if !strings.Contains(tc.body, want) {
					t.Errorf("%s body gate missing %q", tc.name, want)
				}
			}
			// Ordering is scoped to the operation body (see the F01 test
			// above for why a full-script Index check would be vacuous):
			// repository preflight, then the prerelease gate, then the
			// adoption check/emission and the install call.
			gateIdx := strings.Index(tc.body, gate)
			repoIdx := strings.Index(tc.body, "Test-PSMRepository $Repo")
			adoptCheckIdx := strings.Index(tc.body, "Get-PSMManagedInstalled $Name $Pin")
			adoptEmitIdx := strings.Index(tc.body, "Emit-OK (ConvertTo-PSMData")
			installIdx := strings.Index(tc.body, "Invoke-PSMInstall $Name $Pin $Repo $Pre $true")
			if repoIdx < 0 || gateIdx < 0 || adoptCheckIdx < 0 || adoptEmitIdx < 0 || installIdx < 0 {
				t.Fatalf("body missing a required element (repo %d, gate %d, adopt-check %d, adopt-emit %d, install %d)",
					repoIdx, gateIdx, adoptCheckIdx, adoptEmitIdx, installIdx)
			}
			if repoIdx >= gateIdx || gateIdx >= adoptCheckIdx || gateIdx >= adoptEmitIdx || gateIdx >= installIdx {
				t.Errorf("prerelease gate must run after the repository preflight but before adoption and install (repo %d, gate %d, adopt-check %d, adopt-emit %d, install %d)",
					repoIdx, gateIdx, adoptCheckIdx, adoptEmitIdx, installIdx)
			}
		})
	}
}

// TestPowershellModulePrereleasePinWithoutAllow_MapsGateEnvelope_F05 pins
// the Go-side mapping of the host gate's envelope: a stubbed
// version_not_available envelope carrying the gate message for a
// prerelease pin with allow_prerelease=false surfaces as
// PowershellModuleErrorVersionNotAvailable with the hint intact, for both
// Create and Update, and the script sent still carries the pin, -Pre:$false
// and the host-side gate (the gate condition itself is pinned by
// TestPowershellModulePrereleaseGateBeforeAdoption_F05 above).
func TestPowershellModulePrereleasePinWithoutAllow_MapsGateEnvelope_F05(t *testing.T) {
	gateMsg := "Pinned version '6.1.0-rc1' looks like a prerelease but allow_prerelease is false. " +
		"Hint: pinned version '6.1.0-rc1' looks like a prerelease; set allow_prerelease = true to install it."
	for _, tc := range []struct {
		name string
		op   func(pm *PowershellModuleClientImpl) error
	}{
		{"create", func(pm *PowershellModuleClientImpl) error {
			_, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester", Version: "6.1.0-rc1"})
			return err
		}},
		{"update toggle true->false", func(pm *PowershellModuleClientImpl) error {
			_, err := pm.Update(context.Background(), PowershellModuleInput{Name: "Pester", Version: "6.1.0-rc1"})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmErrEnvelope(t, "version_not_available", gateMsg), &script, &calls)()

			err := tc.op(pm)
			if err == nil {
				t.Fatal("expected version_not_available error, got success")
			}
			if !IsPowershellModuleError(err, PowershellModuleErrorVersionNotAvailable) {
				t.Errorf("err = %v, want version_not_available", err)
			}
			if !errors.Is(err, ErrPowershellModuleVersionNotAvailable) {
				t.Errorf("errors.Is(err, ErrPowershellModuleVersionNotAvailable) = false for %v", err)
			}
			if !strings.Contains(err.Error(), "set allow_prerelease = true to install it") {
				t.Errorf("gate hint lost in err: %q", err.Error())
			}
			if calls != 1 {
				t.Errorf("calls = %d, want exactly 1 envelope call", calls)
			}
			for _, want := range []string{
				"-Pin '6.1.0-rc1'", "-Pre:$false",
				"($Pin -match '-')", "Emit-Err 'version_not_available'",
			} {
				if !strings.Contains(script, want) {
					t.Errorf("script missing %q", want)
				}
			}
		})
	}
}

// F06: PSResourceGet 1.0.4.1 reports an unknown package / pinned version
// as "Package(s) '<name>' could not be installed from repository
// '<repo>'." (ResourceNotFoundException). That verbatim phrasing must
// classify as not_found in Classify-PowerShellModule so the existing
// Emit-PSMInstallErr remap yields version_not_available when pinned and
// install_failed when unpinned. The classifier is PowerShell, so this
// test extracts the production not_found row regex from the header const
// and compiles it (RE2 accepts the constructs used) instead of consulting
// a duplicated copy of the pattern.
func TestPowershellModuleClassifierCouldNotBeInstalledFromRepository_F06(t *testing.T) {
	header := psPowershellModuleHeader

	// Locate the classifier row carrying the F06 alternative: the row
	// line (not the explanatory PS comment above it) maps to not_found.
	var row string
	for _, line := range strings.Split(header, "\n") {
		if strings.Contains(line, "could not be installed from repository") && strings.Contains(line, "'not_found'") {
			row = line
			break
		}
	}
	if row == "" {
		t.Fatal("classifier header has no not_found row for the PSResourceGet install message (F06)")
	}
	if !strings.Contains(row, `Package\(s\)`) {
		t.Errorf("F06 row must anchor on the verbatim Package(s) phrasing, row = %q", row)
	}

	// Repository rows (and the version row) precede the not_found row in
	// the first-match table and must keep taking precedence.
	rowIdx := strings.Index(header, row)
	if repoIdx := strings.Index(header, "'repository_not_found'"); repoIdx < 0 || repoIdx > rowIdx {
		t.Errorf("repository_not_found rows must precede the F06 not_found row (repo %d, row %d)", repoIdx, rowIdx)
	}
	if verIdx := strings.Index(header, "'version_not_available'"); verIdx < 0 || verIdx > rowIdx {
		t.Errorf("version_not_available row must precede the F06 not_found row (version %d, row %d)", verIdx, rowIdx)
	}

	// Extract the row's pattern (between the first quote and the closing
	// "', 'not_found'") and compile the production text as-is.
	start := strings.Index(row, "'")
	end := strings.Index(row, "', 'not_found'")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("cannot extract not_found row pattern from %q", row)
	}
	pattern := row[start+1 : end]
	rowRe, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("compile extracted not_found pattern %q: %v", pattern, err)
	}
	for _, msg := range []string{
		"Package(s) 'Pester' could not be installed from repository 'PSGallery'.",
		"Package(s) 'TfAccNoSuch2612240843' could not be installed from repository 'PSGallery'.",
	} {
		if !rowRe.MatchString(msg) {
			t.Errorf("probe message %q must match the not_found row pattern %q", msg, pattern)
		}
	}

	// Precision: the F06 alternative alone requires the Package(s) ...
	// could not be installed from repository shape, so generic
	// download/network install failures stay out of not_found.
	alt := pattern[strings.LastIndex(pattern, "|")+1:]
	altRe, err := regexp.Compile(alt)
	if err != nil {
		t.Fatalf("compile F06 alternative %q: %v", alt, err)
	}
	for _, msg := range []string{
		"Package(s) 'Pester' could not be downloaded from repository 'PSGallery'.",
		"install failed: network unreachable while contacting PSGallery",
		"Package(s) 'Pester' failed to install.",
	} {
		if altRe.MatchString(msg) {
			t.Errorf("F06 alternative %q must not match generic failure %q", alt, msg)
		}
	}

	// The pin-aware remap F06 relies on, plus the prerelease hint.
	for _, want := range []string{
		"if ($k -eq 'not_found') {",
		"if (-not [string]::IsNullOrWhiteSpace($Pin)) { $k = 'version_not_available' } else { $k = 'install_failed' }",
		"set allow_prerelease = true to install it",
	} {
		if !strings.Contains(header, want) {
			t.Errorf("header missing Emit-PSMInstallErr remap fragment %q", want)
		}
	}
}

// TestPowershellModuleInstallNotFoundMessage_MapsByPin_F06 pins the three
// regress-F06 legs at the Go envelope-mapping layer. The stubs model the
// post-fix host envelope (classifier + remap host-side, pinned by
// TestPowershellModuleClassifierCouldNotBeInstalledFromRepository_F06):
// pinned nonexistent version/module -> version_not_available (Create and
// Update), unpinned nonexistent module -> install_failed.
func TestPowershellModuleInstallNotFoundMessage_MapsByPin_F06(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kind     string
		msg      string
		op       func(pm *PowershellModuleClientImpl) error
		want     PowershellModuleErrorKind
		sentinel error
	}{
		{
			name: "pinned nonexistent version on create",
			kind: "version_not_available",
			msg:  "Package(s) 'Pester' could not be installed from repository 'PSGallery'.",
			op: func(pm *PowershellModuleClientImpl) error {
				_, err := pm.Create(context.Background(), PowershellModuleInput{Name: "Pester", Version: "9.9.9"})
				return err
			},
			want:     PowershellModuleErrorVersionNotAvailable,
			sentinel: ErrPowershellModuleVersionNotAvailable,
		},
		{
			name: "pinned nonexistent version on update",
			kind: "version_not_available",
			msg:  "Package(s) 'Pester' could not be installed from repository 'PSGallery'.",
			op: func(pm *PowershellModuleClientImpl) error {
				_, err := pm.Update(context.Background(), PowershellModuleInput{Name: "Pester", Version: "9.9.9"})
				return err
			},
			want:     PowershellModuleErrorVersionNotAvailable,
			sentinel: ErrPowershellModuleVersionNotAvailable,
		},
		{
			name: "pinned nonexistent module",
			kind: "version_not_available",
			msg:  "Package(s) 'TfAccNoSuch2612240843' could not be installed from repository 'PSGallery'.",
			op: func(pm *PowershellModuleClientImpl) error {
				_, err := pm.Create(context.Background(), PowershellModuleInput{Name: "TfAccNoSuch2612240843", Version: "1.0.0"})
				return err
			},
			want:     PowershellModuleErrorVersionNotAvailable,
			sentinel: ErrPowershellModuleVersionNotAvailable,
		},
		{
			name: "unpinned nonexistent module stays install_failed",
			kind: "install_failed",
			msg:  "Package(s) 'TfAccNoSuch2612240843' could not be installed from repository 'PSGallery'.",
			op: func(pm *PowershellModuleClientImpl) error {
				_, err := pm.Create(context.Background(), PowershellModuleInput{Name: "TfAccNoSuch2612240843"})
				return err
			},
			want:     PowershellModuleErrorInstallFailed,
			sentinel: ErrPowershellModuleInstallFailed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := psmNewClient(t)
			calls := 0
			var script string
			defer psmStubCapturing(psmErrEnvelope(t, tc.kind, tc.msg), &script, &calls)()

			err := tc.op(pm)
			if err == nil {
				t.Fatal("expected error, got success")
			}
			if !IsPowershellModuleError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
			if !errors.Is(err, tc.sentinel) {
				t.Errorf("errors.Is sentinel mismatch for %v", err)
			}
			if !strings.Contains(err.Error(), tc.msg) {
				t.Errorf("probe message lost in err: %q", err.Error())
			}
		})
	}
}

// -----------------------------------------------------------------------------
// PowerShell script-text invariants
// -----------------------------------------------------------------------------

func TestPowershellModuleScriptInvariants(t *testing.T) {
	header := psPowershellModuleHeader
	for _, want := range []string{
		"function Classify-PowerShellModule",
		"'permission_denied'", "'repository_not_found'", "'module_missing'",
		"'version_not_available'", "'not_found'", "'remove_failed'", "'install_failed'",
		"function Ensure-PowerShellModuleEngine",
		"Install-PSResource", "Get-InstalledPSResource", "Uninstall-PSResource", "Get-PSResourceRepository",
		"PowerShell 7.4+",
		"Scope = 'AllUsers'", "TrustRepository = $true", "AcceptLicense = $true", "Confirm = $false",
		"Get-InstalledPSResource -Name $Name -Version $Pin -Scope AllUsers",
		"Get-InstalledPSResource -Name $Name -Scope AllUsers",
		"Test-PSMInboxInfo", "$PSHOME",
		// Prerelease reconstruction: PSResourceInfo.Version is numeric
		// only; the full version must be rebuilt from Prerelease.
		"function Get-PSMFullVersion", "Prerelease", "IsPrerelease",
		"function Test-PSMInfoIsPrerelease",
		// Highest-version pick: full version as sort key, and a release
		// outranks a prerelease of the same base version (6.0.0 > 6.0.0-beta).
		"{ if (Test-PSMInfoIsPrerelease $_) { 0 } else { 1 } }",
		"installed_version = (Get-PSMFullVersion $Info)",
		"Test-PSMVersionEqual $Pin $pickFull",
		"Get-PSMFullVersion $_",
		"No match was found",
		"repository_not_found",
		"version_not_converged",
		"Get-Module -ListAvailable",
	} {
		if !strings.Contains(header, want) {
			t.Errorf("header missing %q", want)
		}
	}

	// Repository preflight must run before any install attempt.
	createBody := psPowershellModuleCreateBody
	if strings.Index(createBody, "Test-PSMRepository $Repo") > strings.Index(createBody, "Invoke-PSMInstall") {
		t.Error("create body must preflight the repository before installing")
	}
	updateBody := psPowershellModuleUpdateBody
	if strings.Index(updateBody, "Test-PSMRepository $Repo") > strings.Index(updateBody, "Invoke-PSMInstall") {
		t.Error("update body must preflight the repository before installing")
	}

	// F01: the pinned install paths (reached only when the exact pin is
	// absent) must pass -Reinstall so a same-numeric-base prerelease/stable
	// cousin is replaced instead of warning "already installed" and
	// no-opping. Create has the single pinned install; Update has the
	// pinned install plus the unpinned track-latest install, both forced.
	if strings.Contains(createBody, "Invoke-PSMInstall $Name $Pin $Repo $Pre $false") {
		t.Error("create pinned install must use -Reinstall (F01), found $false")
	}
	if n := strings.Count(createBody, "Invoke-PSMInstall $Name $Pin $Repo $Pre $true"); n != 1 {
		t.Errorf("create body must call Invoke-PSMInstall with $true exactly once, got %d", n)
	}
	if strings.Contains(updateBody, "Invoke-PSMInstall $Name $Pin $Repo $Pre $false") {
		t.Error("update pinned install must use -Reinstall (F01), found $false")
	}
	if n := strings.Count(updateBody, "Invoke-PSMInstall $Name $Pin $Repo $Pre $true"); n != 2 {
		t.Errorf("update body must call Invoke-PSMInstall with $true twice (pinned + unpinned), got %d", n)
	}
	if !strings.Contains(header, "if ($Reinstall) { $params['Reinstall'] = $true }") {
		t.Error("Invoke-PSMInstall must forward $Reinstall as -Reinstall")
	}

	deleteBody := psPowershellModuleDeleteBody
	for _, want := range []string{
		"Invoke-PSMDeleteEntry", "Invoke-PSMDeleteWithoutEngine",
		"Scope = 'AllUsers'", "Uninstall-PSResource @params",
		"inbox module", "remove_failed",
		// Pinned prerelease delete: match and uninstall on the full
		// version, passing -Prerelease for prerelease targets.
		"Test-PSMVersionEqual $Pin (Get-PSMFullVersion $info)",
		"$ver = Get-PSMFullVersion $t",
		"Test-PSMInfoIsPrerelease $t",
		"$params['Prerelease'] = $true",
	} {
		if !strings.Contains(deleteBody, want) {
			t.Errorf("delete body missing %q", want)
		}
	}

	all := header + psPowershellModuleCreateBody + psPowershellModuleUpdateBody + psPowershellModuleReadBody + deleteBody
	// Scripts run inside the shared persistent session (#81): a bare exit
	// statement would kill the session for every later call.
	for _, line := range strings.Split(all, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "exit" || strings.HasPrefix(trimmed, "exit ") {
			t.Errorf("script must never exit the persistent session, found line %q", line)
		}
	}
	// Installs/reads/uninstalls must never silently drop to CurrentUser.
	if strings.Contains(all, "Scope = 'CurrentUser'") || strings.Contains(all, "Scope='CurrentUser'") {
		t.Error("scripts must always use AllUsers scope explicitly")
	}
	// No site may treat the numeric-only PSResourceInfo.Version as the
	// full version: emitting, comparing, sorting or uninstalling on it
	// truncates prereleases (the helper's own read and the Get-Module
	// description fallback are the only legitimate raw uses).
	for _, bad := range []string{
		"installed_version = [string]$Info.Version",
		"Test-PSMVersionEqual $Pin ([string]$pick.Version)",
		"Test-PSMVersionEqual $Pin ([string]$info.Version)",
		"$ver = [string]$t.Version",
		"Get-PSMVersionSortKey ([string]$_.Version)",
		"if ($ver -match '-') { $params['Prerelease'] = $true }",
	} {
		if strings.Contains(all, bad) {
			t.Errorf("script must use Get-PSMFullVersion instead of raw Version %q", bad)
		}
	}
}
