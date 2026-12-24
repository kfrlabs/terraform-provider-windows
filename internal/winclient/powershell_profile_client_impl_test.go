// Package winclient — unit tests for PowershellProfileClientImpl.
//
// These tests stub the package-level seam runPowershellProfilePowerShell
// (host-side $PROFILE path resolution) and inject a fake FileClient for the
// delegated file operations. They never open a real SSH connection.
//
// Coverage targets:
//
//   - PowershellProfileError kinds/sentinels/Is/IsPowershellProfileError
//   - mapPowershellProfileKind (all known kinds + unknown fallback)
//   - (edition, profile_type) validation before any PS/file call, bad
//     base64 / oversized content rejected as invalid_input
//   - path validation gate (isValidPowershellProfilePath) and the
//     resolution payload handling (null data, malformed payload, invalid
//     path, remote kinds incl. edition_not_available hints, transport
//     error, timeout/cancel, envelope-wins-over-transport-error)
//   - Create/Read/Update/Delete/ReadContent happy paths against the fake
//     FileClient, delegated FileError mapping (incl. type_conflict /
//     locked / disk_full suffixes), post-write SHA-256 verification,
//     the Update no-op fast path, idempotent/absent semantics
//   - PowerShell script-text invariants (resolution precedence order,
//     classifier kinds, validated .ps1 gate, no guessed writes)
package winclient

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// -----------------------------------------------------------------------------
// Fakes and helpers
// -----------------------------------------------------------------------------

// fakePowershellProfileFileClient is a scripted FileClient standing in for
// the delegated windows_file machinery.
type fakePowershellProfileFileClient struct {
	setOut   *FileState
	setErr   error
	setCalls int
	lastSet  FileInput

	readOut   *FileState
	readErr   error
	readCalls int
	lastRead  string

	readContentOut   *FileContent
	readContentErr   error
	readContentCalls int
	lastReadContent  string
	lastMaxBytes     int64

	deleteErr   error
	deleteCalls int
	lastDelete  string
}

func (f *fakePowershellProfileFileClient) Set(_ context.Context, in FileInput) (*FileState, error) {
	f.setCalls++
	f.lastSet = in
	return f.setOut, f.setErr
}

func (f *fakePowershellProfileFileClient) Read(_ context.Context, path string) (*FileState, error) {
	f.readCalls++
	f.lastRead = path
	return f.readOut, f.readErr
}

func (f *fakePowershellProfileFileClient) ReadContent(_ context.Context, path string, maxBytes int64) (*FileContent, error) {
	f.readContentCalls++
	f.lastReadContent = path
	f.lastMaxBytes = maxBytes
	return f.readContentOut, f.readContentErr
}

func (f *fakePowershellProfileFileClient) Delete(_ context.Context, path string) error {
	f.deleteCalls++
	f.lastDelete = path
	return f.deleteErr
}

const (
	pspTestEdition     = PowershellProfileEditionPwsh
	pspTestProfileType = PowershellProfileTypeAllUsersAllHosts
	pspTestPath        = `C:\Program Files\PowerShell\7\profile.ps1`
	pspTestContent     = "hello"
)

func pspTestContentB64() string {
	return base64.StdEncoding.EncodeToString([]byte(pspTestContent))
}

func pspTestSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func pspNewImpl(t *testing.T, fake *fakePowershellProfileFileClient) *PowershellProfileClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "winpsp01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &PowershellProfileClientImpl{c: c, file: fake}
}

// stubPowershellProfileRun replaces runPowershellProfilePowerShell for the
// duration of a test and returns a restore closure.
func stubPowershellProfileRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runPowershellProfilePowerShell
	runPowershellProfilePowerShell = fn
	return func() { runPowershellProfilePowerShell = prev }
}

func pspOKEnvelope(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok envelope: %v", err)
	}
	return string(b) + "\n"
}

func pspErrEnvelope(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{"edition": pspTestEdition, "profile_type": pspTestProfileType},
	})
	if err != nil {
		t.Fatalf("marshal err envelope: %v", err)
	}
	return string(b) + "\n"
}

func pspResolveOK(t *testing.T, path, source string) string {
	t.Helper()
	return pspOKEnvelope(t, map[string]any{"path": path, "source": source})
}

// pspStubResolve stubs the resolver to always succeed with path/source and
// records the last script plus the call count.
func pspStubResolve(t *testing.T, path, source string, lastScript *string, calls *int) func() {
	t.Helper()
	stdout := pspResolveOK(t, path, source)
	return stubPowershellProfileRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		*lastScript = script
		*calls++
		return stdout, "", nil
	})
}

func pspOKFileState(sha string) *FileState {
	return &FileState{
		Path:          pspTestPath,
		SHA256:        sha,
		SizeBytes:     int64(len(pspTestContent)),
		LastWriteTime: "2026-12-24T00:00:00Z",
	}
}

func pspValidInput() PowershellProfileInput {
	return PowershellProfileInput{
		Edition:       pspTestEdition,
		ProfileType:   pspTestProfileType,
		ContentBase64: pspTestContentB64(),
		Overwrite:     true,
		CreateParents: true,
	}
}

// -----------------------------------------------------------------------------
// Constructors
// -----------------------------------------------------------------------------

func TestPowershellProfileConstructors(t *testing.T) {
	c, err := New(Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	impl := NewPowershellProfileClient(c)
	if impl == nil {
		t.Fatal("NewPowershellProfileClient returned nil")
	}
	if impl.c != c {
		t.Error("underlying client not stored")
	}
	if impl.fileClient() == nil {
		t.Error("constructor must wire the delegated FileClient")
	}
	alias := NewWindowsPowershellProfileClient(c)
	if alias == nil || alias.c != c || alias.fileClient() == nil {
		t.Error("NewWindowsPowershellProfileClient alias not wired to the same client")
	}
	var _ PowershellProfileClient = impl
	var _ PowershellProfileClient = alias

	// A bare struct literal (tests) lazily builds the file client.
	bare := &PowershellProfileClientImpl{c: c}
	if bare.fileClient() == nil {
		t.Error("bare impl must lazily build a FileClient")
	}
}

// -----------------------------------------------------------------------------
// PowershellProfileError type
// -----------------------------------------------------------------------------

func TestPowershellProfileErrorKindStrings(t *testing.T) {
	cases := map[PowershellProfileErrorKind]string{
		PowershellProfileErrorNotFound:             "not_found",
		PowershellProfileErrorAlreadyExists:        "already_exists",
		PowershellProfileErrorPermissionDenied:     "permission_denied",
		PowershellProfileErrorPathNotFound:         "path_not_found",
		PowershellProfileErrorInvalidInput:         "invalid_input",
		PowershellProfileErrorChecksumMismatch:     "checksum_mismatch",
		PowershellProfileErrorEditionNotAvailable:  "edition_not_available",
		PowershellProfileErrorPathResolutionFailed: "path_resolution_failed",
		PowershellProfileErrorTimeout:              "timeout",
		PowershellProfileErrorUnknown:              "unknown",
	}
	for kind, want := range cases {
		if string(kind) != want {
			t.Errorf("kind string = %q, want %q", string(kind), want)
		}
	}
}

func TestPowershellProfileError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("transport failed")
	e := NewPowershellProfileError(PowershellProfileErrorPermissionDenied, "access denied", cause,
		map[string]string{"edition": pspTestEdition, "profile_type": pspTestProfileType})
	msg := e.Error()
	for _, want := range []string{"windows_powershell_profile", "permission_denied", "access denied", "transport failed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() missing %q: %q", want, msg)
		}
	}
	if !errors.Is(e, cause) {
		t.Error("Unwrap should return the cause")
	}
	if e.Context["edition"] != pspTestEdition {
		t.Error("context not preserved")
	}

	e2 := NewPowershellProfileError(PowershellProfileErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("nil cause must not leak into Error(): %q", e2.Error())
	}
	if e2.Unwrap() != nil {
		t.Error("Unwrap with no cause should return nil")
	}
}

func TestPowershellProfileError_IsAndSentinels(t *testing.T) {
	cases := []struct {
		kind     PowershellProfileErrorKind
		sentinel *PowershellProfileError
	}{
		{PowershellProfileErrorNotFound, ErrPowershellProfileNotFound},
		{PowershellProfileErrorAlreadyExists, ErrPowershellProfileAlreadyExists},
		{PowershellProfileErrorPermissionDenied, ErrPowershellProfilePermissionDenied},
		{PowershellProfileErrorPathNotFound, ErrPowershellProfilePathNotFound},
		{PowershellProfileErrorInvalidInput, ErrPowershellProfileInvalidInput},
		{PowershellProfileErrorChecksumMismatch, ErrPowershellProfileChecksumMismatch},
		{PowershellProfileErrorEditionNotAvailable, ErrPowershellProfileEditionNotAvailable},
		{PowershellProfileErrorPathResolutionFailed, ErrPowershellProfilePathResolutionFailed},
		{PowershellProfileErrorTimeout, ErrPowershellProfileTimeout},
		{PowershellProfileErrorUnknown, ErrPowershellProfileUnknown},
	}
	for _, tc := range cases {
		e := NewPowershellProfileError(tc.kind, "test", nil, nil)
		if !errors.Is(e, tc.sentinel) {
			t.Errorf("errors.Is(%v, sentinel) should match by kind", tc.kind)
		}
		if !IsPowershellProfileError(e, tc.kind) {
			t.Errorf("IsPowershellProfileError(%v) should match", tc.kind)
		}
	}
	e := NewPowershellProfileError(PowershellProfileErrorNotFound, "x", nil, nil)
	if errors.Is(e, ErrPowershellProfileTimeout) {
		t.Error("errors.Is across kinds must not match")
	}
	if IsPowershellProfileError(e, PowershellProfileErrorTimeout) {
		t.Error("IsPowershellProfileError across kinds must not match")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against a plain error must be false")
	}
	if IsPowershellProfileError(errors.New("plain"), PowershellProfileErrorNotFound) {
		t.Error("plain error is not a PowershellProfileError")
	}
	if IsPowershellProfileError(nil, PowershellProfileErrorNotFound) {
		t.Error("nil error is not a PowershellProfileError")
	}
	// errors.As reaches the structured error through wrapping.
	wrapped := fmt.Errorf("powershell_profile create: %w", e)
	var pe *PowershellProfileError
	if !errors.As(wrapped, &pe) || pe.Kind != PowershellProfileErrorNotFound {
		t.Errorf("errors.As through wrap failed: %v", wrapped)
	}
}

// -----------------------------------------------------------------------------
// mapPowershellProfileKind + enum helpers
// -----------------------------------------------------------------------------

func TestMapPowershellProfileKind(t *testing.T) {
	for _, kind := range []PowershellProfileErrorKind{
		PowershellProfileErrorNotFound,
		PowershellProfileErrorAlreadyExists,
		PowershellProfileErrorPermissionDenied,
		PowershellProfileErrorPathNotFound,
		PowershellProfileErrorInvalidInput,
		PowershellProfileErrorChecksumMismatch,
		PowershellProfileErrorEditionNotAvailable,
		PowershellProfileErrorPathResolutionFailed,
		PowershellProfileErrorTimeout,
	} {
		if got := mapPowershellProfileKind(string(kind)); got != kind {
			t.Errorf("mapPowershellProfileKind(%q) = %q, want passthrough", string(kind), string(got))
		}
	}
	for _, bad := range []string{"", "garbage_kind", "NOT_FOUND", "unknown"} {
		if got := mapPowershellProfileKind(bad); got != PowershellProfileErrorUnknown {
			t.Errorf("mapPowershellProfileKind(%q) = %q, want unknown", bad, string(got))
		}
	}
}

func TestPowershellProfileEnumHelpers(t *testing.T) {
	props := map[string]string{
		PowershellProfileTypeAllUsersAllHosts:       "AllUsersAllHosts",
		PowershellProfileTypeAllUsersCurrentHost:    "AllUsersCurrentHost",
		PowershellProfileTypeCurrentUserAllHosts:    "CurrentUserAllHosts",
		PowershellProfileTypeCurrentUserCurrentHost: "CurrentUserCurrentHost",
	}
	for pt, want := range props {
		if got := powershellProfilePropertyName(pt); got != want {
			t.Errorf("property(%q) = %q, want %q", pt, got, want)
		}
	}
	if got := powershellProfilePropertyName("bogus"); got != "" {
		t.Errorf("property(bogus) = %q, want empty", got)
	}

	files := map[string]string{
		PowershellProfileTypeAllUsersAllHosts:       "profile.ps1",
		PowershellProfileTypeAllUsersCurrentHost:    "Microsoft.PowerShell_profile.ps1",
		PowershellProfileTypeCurrentUserAllHosts:    "profile.ps1",
		PowershellProfileTypeCurrentUserCurrentHost: "Microsoft.PowerShell_profile.ps1",
	}
	for pt, want := range files {
		if got := powershellProfileFileName(pt); got != want {
			t.Errorf("fileName(%q) = %q, want %q", pt, got, want)
		}
	}
	if got := powershellProfileFileName("bogus"); got != "" {
		t.Errorf("fileName(bogus) = %q, want empty", got)
	}
}

// -----------------------------------------------------------------------------
// Validation (no PS/file call on rejection)
// -----------------------------------------------------------------------------

func TestValidatePowershellProfilePair(t *testing.T) {
	for _, edition := range []string{PowershellProfileEditionPwsh, PowershellProfileEditionPowershell} {
		for _, pt := range []string{
			PowershellProfileTypeAllUsersAllHosts,
			PowershellProfileTypeAllUsersCurrentHost,
			PowershellProfileTypeCurrentUserAllHosts,
			PowershellProfileTypeCurrentUserCurrentHost,
		} {
			if err := validatePowershellProfilePair(edition, pt); err != nil {
				t.Errorf("pair (%q,%q) must be valid: %v", edition, pt, err)
			}
		}
	}
	for _, tc := range []struct{ edition, pt string }{
		{"", pspTestProfileType},
		{"PWSH", pspTestProfileType},
		{"Pwsh", pspTestProfileType},
		{"powershell7", pspTestProfileType},
		{"powershell51", pspTestProfileType},
		{"51", pspTestProfileType},
		{"pwsh;evil", pspTestProfileType},
		{pspTestEdition, ""},
		{pspTestEdition, "AllUsersAllHosts"},
		{pspTestEdition, "allusersallhosts"},
		{pspTestEdition, "profile"},
		{pspTestEdition, "all_users_all_hosts;evil"},
	} {
		err := validatePowershellProfilePair(tc.edition, tc.pt)
		if !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
			t.Errorf("pair (%q,%q) err = %v, want invalid_input", tc.edition, tc.pt, err)
		}
		if !errors.Is(err, ErrPowershellProfileInvalidInput) {
			t.Errorf("pair (%q,%q) errors.Is sentinel mismatch: %v", tc.edition, tc.pt, err)
		}
	}
}

func TestValidatePowershellProfileInput_ContentRequiredForCreate(t *testing.T) {
	// Bad base64 -> invalid_input.
	bad := pspValidInput()
	bad.ContentBase64 = "!!!not-base64!!!"
	if err := validatePowershellProfileInput(bad, true); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("bad base64 err = %v, want invalid_input", err)
	}
	// Empty base64 decodes to zero bytes: valid at this layer (the
	// provider always supplies a payload, possibly empty).
	empty := pspValidInput()
	empty.ContentBase64 = ""
	if err := validatePowershellProfileInput(empty, true); err != nil {
		t.Errorf("empty base64 must validate, got %v", err)
	}
	// Delete (needContent=false) ignores content entirely.
	bad.ContentBase64 = "!!!"
	if err := validatePowershellProfileInput(bad, false); err != nil {
		t.Errorf("delete validation must ignore content, got %v", err)
	}
	// Oversized payload (> FileMaxContentBytes) -> invalid_input.
	big := make([]byte, FileMaxContentBytes+1)
	bigInput := pspValidInput()
	bigInput.ContentBase64 = base64.StdEncoding.EncodeToString(big)
	if err := validatePowershellProfileInput(bigInput, true); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("oversized err = %v, want invalid_input", err)
	}
}

func TestPowershellProfileValidationRejectsBeforeAnyCall(t *testing.T) {
	fake := &fakePowershellProfileFileClient{}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	in := pspValidInput()
	in.Edition = "powershell7"
	if _, err := impl.Create(context.Background(), in); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("Create bad edition err = %v, want invalid_input", err)
	}
	if _, err := impl.Update(context.Background(), in); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("Update bad edition err = %v, want invalid_input", err)
	}
	if err := impl.Delete(context.Background(), in); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("Delete bad edition err = %v, want invalid_input", err)
	}
	if _, err := impl.Read(context.Background(), "pwsh", "bogus_type"); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("Read bad type err = %v, want invalid_input", err)
	}
	if _, err := impl.ReadContent(context.Background(), "", pspTestProfileType, 0); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("ReadContent bad edition err = %v, want invalid_input", err)
	}
	badB64 := pspValidInput()
	badB64.ContentBase64 = "not!base64"
	if _, err := impl.Create(context.Background(), badB64); !IsPowershellProfileError(err, PowershellProfileErrorInvalidInput) {
		t.Errorf("Create bad base64 err = %v, want invalid_input", err)
	}
	if calls != 0 {
		t.Errorf("invalid input must never reach PowerShell, resolver calls = %d", calls)
	}
	if fake.setCalls != 0 || fake.readCalls != 0 || fake.deleteCalls != 0 || fake.readContentCalls != 0 {
		t.Errorf("invalid input must never reach the file client: %+v", fake)
	}
}

func TestDesiredPowershellProfileSHA256(t *testing.T) {
	got, ok := desiredPowershellProfileSHA256(pspTestContentB64())
	if !ok || got != pspTestSHA(pspTestContent) {
		t.Errorf("sha(%q) = %q,%v, want %q,true", pspTestContent, got, ok, pspTestSHA(pspTestContent))
	}
	// Whitespace-wrapped base64 decodes the same.
	wrapped := "aGVs\nbG8=\n"
	got, ok = desiredPowershellProfileSHA256(wrapped)
	if !ok || got != pspTestSHA(pspTestContent) {
		t.Errorf("wrapped sha = %q,%v, want %q,true", got, ok, pspTestSHA(pspTestContent))
	}
	if _, ok := desiredPowershellProfileSHA256("!!!"); ok {
		t.Error("bad base64 must report ok=false")
	}
}

func TestIsValidPowershellProfilePath(t *testing.T) {
	valid := []string{
		pspTestPath,
		`C:\Users\u\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`,
		`c:\windows\system32\windowspowershell\v1.0\profile.ps1`,
		`D:\Profile.PS1`,
		`\\srv01\share\PowerShell\profile.ps1`,
	}
	for _, p := range valid {
		if !isValidPowershellProfilePath(p) {
			t.Errorf("%q must be valid", p)
		}
	}
	invalid := []string{
		"",
		`relative\profile.ps1`,
		`/etc/profile.ps1`,
		`C:profile.ps1`,
		`C:\profile.txt`,
		`C:\profile.ps1.txt`,
		`C:\bad|pipe.ps1`,
		`C:\bad"quote.ps1`,
		strings.Repeat("a", 1020) + ".ps1", // > 1024 chars, no drive prefix either way
		`C:\` + strings.Repeat("a", 1022) + `.ps1`,
	}
	for _, p := range invalid {
		if isValidPowershellProfilePath(p) {
			t.Errorf("%q must be invalid", p)
		}
	}
}

// -----------------------------------------------------------------------------
// Path resolution (resolvePath)
//
// The stub below models runPowershellProfilePowerShell: it receives the
// full header + call script and returns one envelope line.
// -----------------------------------------------------------------------------

func TestResolvePath_HappyAndScriptShape(t *testing.T) {
	fake := &fakePowershellProfileFileClient{}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	got, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
	if err != nil {
		t.Fatalf("resolvePath: %v", err)
	}
	if got != pspTestPath {
		t.Errorf("resolved = %q, want %q", got, pspTestPath)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
	for _, want := range []string{
		"Resolve-PowershellProfilePath -Edition 'pwsh' -ProfileType 'all_users_all_hosts'",
		"function Classify-PowershellProfile",
		"function Resolve-PowershellProfilePath",
		"AllUsersAllHosts",
		"-NoProfile -NonInteractive",
		"Get-PSPTargetExe",
		"Test-PSPValidPath",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("resolution script missing %q", want)
		}
	}
}

func TestResolvePath_EmptyPayloadIsPathResolutionFailed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stdout string
	}{
		{"null data", pspOKEnvelope(t, nil)},
		{"empty data object", pspOKEnvelope(t, map[string]any{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
			defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				return tc.stdout, "", nil
			})()
			_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
			if !IsPowershellProfileError(err, PowershellProfileErrorPathResolutionFailed) {
				t.Errorf("err = %v, want path_resolution_failed", err)
			}
		})
	}
}

func TestResolvePath_InvalidReturnedPathIsPathResolutionFailed(t *testing.T) {
	for _, path := range []string{"relative\\profile.ps1", `C:\profile.txt`, "   "} {
		impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
		stdout := pspResolveOK(t, path, "arithmetic")
		defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return stdout, "", nil
		})()
		_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
		if !IsPowershellProfileError(err, PowershellProfileErrorPathResolutionFailed) {
			t.Errorf("path %q err = %v, want path_resolution_failed", path, err)
		}
	}
}

func TestResolvePath_MalformedPayloadIsUnknown(t *testing.T) {
	impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
	// path is a number, not a string: payload unmarshal must fail.
	stdout := pspOKEnvelope(t, map[string]any{"path": 123, "source": "arithmetic"})
	defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stdout, "", nil
	})()
	_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
	if !IsPowershellProfileError(err, PowershellProfileErrorUnknown) {
		t.Errorf("err = %v, want unknown", err)
	}
}

func TestResolvePath_RemoteErrorKindsAndHints(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		want    PowershellProfileErrorKind
		hintSub string
	}{
		{"edition_not_available", PowershellProfileErrorEditionNotAvailable, "Install the target PowerShell edition"},
		{"path_resolution_failed", PowershellProfileErrorPathResolutionFailed, "No path was guessed"},
		{"permission_denied", PowershellProfileErrorPermissionDenied, "elevated/local-admin"},
		{"invalid_input", PowershellProfileErrorInvalidInput, ""},
		{"not_found", PowershellProfileErrorNotFound, ""},
		{"bogus_kind", PowershellProfileErrorUnknown, ""},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
			stdout := pspErrEnvelope(t, tc.kind, "host said no")
			defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				return stdout, "", nil
			})()
			_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
			if err == nil {
				t.Fatal("expected error")
			}
			if !IsPowershellProfileError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
			if tc.hintSub != "" && !strings.Contains(err.Error(), tc.hintSub) {
				t.Errorf("err %q missing hint %q", err.Error(), tc.hintSub)
			}
			if !strings.Contains(err.Error(), "host said no") {
				t.Errorf("remote message lost: %q", err.Error())
			}
		})
	}
}

func TestResolvePath_TransportTimeoutAndMalformedOutput(t *testing.T) {
	t.Run("transport error maps to unknown", func(t *testing.T) {
		impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
		defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "connection refused", errors.New("dial error")
		})()
		_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
		if !IsPowershellProfileError(err, PowershellProfileErrorUnknown) {
			t.Errorf("err = %v, want unknown", err)
		}
	})

	t.Run("deadline exceeded maps to timeout", func(t *testing.T) {
		impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
		defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "", context.DeadlineExceeded
		})()
		_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
		if !IsPowershellProfileError(err, PowershellProfileErrorTimeout) {
			t.Errorf("err = %v, want timeout", err)
		}
		if !strings.Contains(err.Error(), "resolving the AllUsersAllHosts profile") {
			t.Errorf("timeout message should name the profile property: %q", err.Error())
		}
	})

	for _, tc := range []struct {
		name   string
		stdout string
	}{
		{"no JSON at all", "just some noise\n"},
		{"invalid JSON envelope", "{not valid json}\n"},
		{"empty stdout", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
			defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				return tc.stdout, "", nil
			})()
			_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
			if !IsPowershellProfileError(err, PowershellProfileErrorUnknown) {
				t.Errorf("err = %v, want unknown", err)
			}
		})
	}

	t.Run("envelope wins over transport error", func(t *testing.T) {
		impl := pspNewImpl(t, &fakePowershellProfileFileClient{})
		stdout := pspErrEnvelope(t, "edition_not_available", "no pwsh on host")
		defer stubPowershellProfileRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return stdout, "", errors.New("exit status 1")
		})()
		_, err := impl.resolvePath(context.Background(), "create", pspTestEdition, pspTestProfileType)
		if !IsPowershellProfileError(err, PowershellProfileErrorEditionNotAvailable) {
			t.Errorf("err = %v, want edition_not_available (envelope wins over nonzero exit)", err)
		}
	})
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

func TestPowershellProfileCreate_HappyPath(t *testing.T) {
	fake := &fakePowershellProfileFileClient{setOut: pspOKFileState(pspTestSHA(pspTestContent))}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	in := pspValidInput()
	in.Overwrite = false // must propagate verbatim on Create
	st, err := impl.Create(context.Background(), in)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st.Edition != pspTestEdition || st.ProfileType != pspTestProfileType {
		t.Errorf("state identity = %q/%q", st.Edition, st.ProfileType)
	}
	if st.Path != pspTestPath || st.ContentSHA256 != pspTestSHA(pspTestContent) || st.SizeBytes != int64(len(pspTestContent)) || st.LastWriteTime != "2026-12-24T00:00:00Z" {
		t.Errorf("state = %+v", st)
	}
	if fake.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fake.setCalls)
	}
	if fake.lastSet.Path != pspTestPath || fake.lastSet.ContentBase64 != pspTestContentB64() {
		t.Errorf("delegated Set input = %+v", fake.lastSet)
	}
	if fake.lastSet.Overwrite || !fake.lastSet.CreateParents {
		t.Errorf("Overwrite/CreateParents not propagated: %+v", fake.lastSet)
	}
}

func TestPowershellProfileCreate_ChecksumMismatch(t *testing.T) {
	fake := &fakePowershellProfileFileClient{setOut: pspOKFileState(pspTestSHA("tampered"))}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	st, err := impl.Create(context.Background(), pspValidInput())
	if err == nil {
		t.Fatal("expected checksum_mismatch, got success")
	}
	if st != nil {
		t.Errorf("no state may be returned on mismatch, got %+v", st)
	}
	if !IsPowershellProfileError(err, PowershellProfileErrorChecksumMismatch) {
		t.Errorf("err = %v, want checksum_mismatch", err)
	}
	if !errors.Is(err, ErrPowershellProfileChecksumMismatch) {
		t.Errorf("errors.Is sentinel mismatch: %v", err)
	}
	var pe *PowershellProfileError
	if !errors.As(err, &pe) || pe.Context["path"] != pspTestPath || pe.Context["expected_sha256"] != pspTestSHA(pspTestContent) {
		t.Errorf("checksum context wrong: %v", err)
	}
}

func TestPowershellProfileCreate_NilFileStateIsUnknown(t *testing.T) {
	fake := &fakePowershellProfileFileClient{setOut: nil}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	if _, err := impl.Create(context.Background(), pspValidInput()); !IsPowershellProfileError(err, PowershellProfileErrorUnknown) {
		t.Errorf("err = %v, want unknown", err)
	}
}

func TestPowershellProfileCreate_FileErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fileKind FileErrorKind
		want     PowershellProfileErrorKind
		wantSub  string
		sentinel error
	}{
		{"already exists", FileErrorAlreadyExists, PowershellProfileErrorAlreadyExists, "", ErrPowershellProfileAlreadyExists},
		{"permission", FileErrorPermission, PowershellProfileErrorPermissionDenied, "", ErrPowershellProfilePermissionDenied},
		{"path not found", FileErrorPathNotFound, PowershellProfileErrorPathNotFound, "", ErrPowershellProfilePathNotFound},
		{"checksum", FileErrorChecksumMismatch, PowershellProfileErrorChecksumMismatch, "", ErrPowershellProfileChecksumMismatch},
		{"invalid input", FileErrorInvalidInput, PowershellProfileErrorInvalidInput, "", ErrPowershellProfileInvalidInput},
		{"not found", FileErrorNotFound, PowershellProfileErrorNotFound, "", ErrPowershellProfileNotFound},
		{"type conflict", FileErrorTypeConflict, PowershellProfileErrorInvalidInput, "is a directory", ErrPowershellProfileInvalidInput},
		{"locked", FileErrorLocked, PowershellProfileErrorUnknown, "holds the profile file open", ErrPowershellProfileUnknown},
		{"disk full", FileErrorDiskFull, PowershellProfileErrorUnknown, "left untouched", ErrPowershellProfileUnknown},
		{"download failed", FileErrorDownloadFailed, PowershellProfileErrorUnknown, "", ErrPowershellProfileUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellProfileFileClient{
				setErr: NewFileError(tc.fileKind, "file layer refused", nil, map[string]string{"path": pspTestPath}),
			}
			impl := pspNewImpl(t, fake)
			calls := 0
			var script string
			defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

			_, err := impl.Create(context.Background(), pspValidInput())
			if err == nil {
				t.Fatal("expected mapped error, got success")
			}
			if !IsPowershellProfileError(err, tc.want) {
				t.Errorf("err = %v, want kind %s", err, tc.want)
			}
			if !errors.Is(err, tc.sentinel) {
				t.Errorf("errors.Is(err, sentinel) = false for %v", err)
			}
			if !strings.Contains(err.Error(), "file layer refused") {
				t.Errorf("file message lost: %q", err.Error())
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("err %q missing suffix %q", err.Error(), tc.wantSub)
			}
		})
	}

	t.Run("plain file error maps to unknown", func(t *testing.T) {
		fake := &fakePowershellProfileFileClient{setErr: errors.New("socket exploded")}
		impl := pspNewImpl(t, fake)
		calls := 0
		var script string
		defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()
		_, err := impl.Create(context.Background(), pspValidInput())
		if !IsPowershellProfileError(err, PowershellProfileErrorUnknown) || !strings.Contains(err.Error(), "socket exploded") {
			t.Errorf("err = %v, want unknown carrying the cause text", err)
		}
	})

	t.Run("context error from file layer maps to timeout", func(t *testing.T) {
		fake := &fakePowershellProfileFileClient{setErr: fmt.Errorf("set: %w", context.DeadlineExceeded)}
		impl := pspNewImpl(t, fake)
		calls := 0
		var script string
		defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()
		_, err := impl.Create(context.Background(), pspValidInput())
		if !IsPowershellProfileError(err, PowershellProfileErrorTimeout) {
			t.Errorf("err = %v, want timeout", err)
		}
	})
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestPowershellProfileRead_HappyPath(t *testing.T) {
	fake := &fakePowershellProfileFileClient{readOut: pspOKFileState(pspTestSHA(pspTestContent))}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "cross_edition_probe", &script, &calls)()

	st, err := impl.Read(context.Background(), PowershellProfileEditionPowershell, PowershellProfileTypeCurrentUserCurrentHost)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st.Edition != PowershellProfileEditionPowershell || st.ProfileType != PowershellProfileTypeCurrentUserCurrentHost {
		t.Errorf("identity = %q/%q", st.Edition, st.ProfileType)
	}
	if st.Path != pspTestPath || st.ContentSHA256 != pspTestSHA(pspTestContent) {
		t.Errorf("state = %+v", st)
	}
	if fake.lastRead != pspTestPath {
		t.Errorf("delegated Read path = %q, want resolved %q", fake.lastRead, pspTestPath)
	}
	// The resolver script must carry the requested pair, psQuoted.
	for _, want := range []string{"-Edition 'powershell'", "-ProfileType 'current_user_current_host'"} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q", want)
		}
	}
}

func TestPowershellProfileRead_AbsentIsNilNil(t *testing.T) {
	fake := &fakePowershellProfileFileClient{readOut: nil}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	st, err := impl.Read(context.Background(), pspTestEdition, pspTestProfileType)
	if err != nil {
		t.Fatalf("absent Read must be (nil,nil), got %v", err)
	}
	if st != nil {
		t.Errorf("absent Read must return nil state, got %+v", st)
	}
}

func TestPowershellProfileRead_FileErrorMapping(t *testing.T) {
	fake := &fakePowershellProfileFileClient{
		readErr: NewFileError(FileErrorPermission, "denied", nil, nil),
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	st, err := impl.Read(context.Background(), pspTestEdition, pspTestProfileType)
	if st != nil {
		t.Errorf("state must be nil on error, got %+v", st)
	}
	if !IsPowershellProfileError(err, PowershellProfileErrorPermissionDenied) {
		t.Errorf("err = %v, want permission_denied", err)
	}
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

func TestPowershellProfileUpdate_HappyPathForcesOverwrite(t *testing.T) {
	fake := &fakePowershellProfileFileClient{
		readOut: pspOKFileState(pspTestSHA("old-content")),
		setOut:  pspOKFileState(pspTestSHA(pspTestContent)),
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	in := pspValidInput()
	in.Overwrite = false // create-only guardrail: Update must ignore it
	st, err := impl.Update(context.Background(), in)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st.ContentSHA256 != pspTestSHA(pspTestContent) {
		t.Errorf("state = %+v", st)
	}
	if fake.readCalls != 1 || fake.setCalls != 1 {
		t.Fatalf("readCalls=%d setCalls=%d, want 1/1", fake.readCalls, fake.setCalls)
	}
	if !fake.lastSet.Overwrite {
		t.Error("Update must always overwrite the owned file")
	}
}

func TestPowershellProfileUpdate_NoopFastPathSkipsWrite(t *testing.T) {
	fake := &fakePowershellProfileFileClient{
		readOut: pspOKFileState(pspTestSHA(pspTestContent)),
		// setOut deliberately nil: a Set here would surface as unknown.
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	in := pspValidInput()
	in.Overwrite = false
	st, err := impl.Update(context.Background(), in)
	if err != nil {
		t.Fatalf("Update noop: %v", err)
	}
	if fake.setCalls != 0 {
		t.Errorf("identical SHA must skip the write, setCalls=%d", fake.setCalls)
	}
	if st == nil || st.ContentSHA256 != pspTestSHA(pspTestContent) || st.Path != pspTestPath {
		t.Errorf("state = %+v", st)
	}
}

func TestPowershellProfileUpdate_ReadNotFoundStillWrites(t *testing.T) {
	fake := &fakePowershellProfileFileClient{
		readErr: NewFileError(FileErrorNotFound, "gone", nil, nil),
		setOut:  pspOKFileState(pspTestSHA(pspTestContent)),
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	if _, err := impl.Update(context.Background(), pspValidInput()); err != nil {
		t.Fatalf("Update over absent file: %v", err)
	}
	if fake.setCalls != 1 {
		t.Errorf("setCalls = %d, want 1 (absent read must not block the write)", fake.setCalls)
	}
}

func TestPowershellProfileUpdate_ReadOtherErrorSurfaces(t *testing.T) {
	fake := &fakePowershellProfileFileClient{
		readErr: NewFileError(FileErrorPermission, "denied", nil, nil),
		setOut:  pspOKFileState(pspTestSHA(pspTestContent)),
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	_, err := impl.Update(context.Background(), pspValidInput())
	if !IsPowershellProfileError(err, PowershellProfileErrorPermissionDenied) {
		t.Errorf("err = %v, want permission_denied", err)
	}
	if fake.setCalls != 0 {
		t.Errorf("unreadable profile must not be written blind, setCalls=%d", fake.setCalls)
	}
}

func TestPowershellProfileUpdate_ChecksumMismatchAndNilState(t *testing.T) {
	t.Run("checksum mismatch", func(t *testing.T) {
		fake := &fakePowershellProfileFileClient{
			readOut: nil,
			setOut:  pspOKFileState(pspTestSHA("tampered")),
		}
		impl := pspNewImpl(t, fake)
		calls := 0
		var script string
		defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()
		_, err := impl.Update(context.Background(), pspValidInput())
		if !IsPowershellProfileError(err, PowershellProfileErrorChecksumMismatch) {
			t.Errorf("err = %v, want checksum_mismatch", err)
		}
	})

	t.Run("nil set state is unknown", func(t *testing.T) {
		fake := &fakePowershellProfileFileClient{readOut: nil, setOut: nil}
		impl := pspNewImpl(t, fake)
		calls := 0
		var script string
		defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()
		_, err := impl.Update(context.Background(), pspValidInput())
		if !IsPowershellProfileError(err, PowershellProfileErrorUnknown) {
			t.Errorf("err = %v, want unknown", err)
		}
	})

	t.Run("set error maps", func(t *testing.T) {
		fake := &fakePowershellProfileFileClient{
			readOut: nil,
			setErr:  NewFileError(FileErrorPathNotFound, "no dir", nil, nil),
		}
		impl := pspNewImpl(t, fake)
		calls := 0
		var script string
		defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()
		_, err := impl.Update(context.Background(), pspValidInput())
		if !IsPowershellProfileError(err, PowershellProfileErrorPathNotFound) {
			t.Errorf("err = %v, want path_not_found", err)
		}
	})
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestPowershellProfileDelete_HappyPath(t *testing.T) {
	fake := &fakePowershellProfileFileClient{}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	in := PowershellProfileInput{Edition: pspTestEdition, ProfileType: pspTestProfileType}
	if err := impl.Delete(context.Background(), in); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if fake.deleteCalls != 1 || fake.lastDelete != pspTestPath {
		t.Errorf("deleteCalls=%d path=%q, want 1/%q", fake.deleteCalls, fake.lastDelete, pspTestPath)
	}
}

func TestPowershellProfileDelete_FileErrorsMap(t *testing.T) {
	// The real FileClient.Delete is idempotent (absent = nil). A not_found
	// FileError surfacing anyway is mapped into this resource's taxonomy
	// (the provider layer swallows profile not_found on Delete).
	fake := &fakePowershellProfileFileClient{
		deleteErr: NewFileError(FileErrorNotFound, "gone", nil, nil),
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()
	in := PowershellProfileInput{Edition: pspTestEdition, ProfileType: pspTestProfileType}
	if err := impl.Delete(context.Background(), in); !IsPowershellProfileError(err, PowershellProfileErrorNotFound) {
		t.Errorf("err = %v, want mapped not_found", err)
	}

	fake2 := &fakePowershellProfileFileClient{
		deleteErr: NewFileError(FileErrorPermission, "denied", nil, nil),
	}
	impl2 := pspNewImpl(t, fake2)
	if err := impl2.Delete(context.Background(), in); !IsPowershellProfileError(err, PowershellProfileErrorPermissionDenied) {
		t.Errorf("err = %v, want permission_denied", err)
	}

	fake3 := &fakePowershellProfileFileClient{deleteErr: errors.New("plain")}
	impl3 := pspNewImpl(t, fake3)
	if err := impl3.Delete(context.Background(), in); !IsPowershellProfileError(err, PowershellProfileErrorUnknown) {
		t.Errorf("err = %v, want unknown", err)
	}
}

// -----------------------------------------------------------------------------
// ReadContent (import only)
// -----------------------------------------------------------------------------

func TestPowershellProfileReadContent_HappyPathAndDefaults(t *testing.T) {
	fake := &fakePowershellProfileFileClient{
		readContentOut: &FileContent{
			ContentBase64: pspTestContentB64(),
			SizeBytes:     int64(len(pspTestContent)),
			SHA256:        pspTestSHA(pspTestContent),
		},
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	// maxBytes<=0 defaults to the import ceiling.
	got, err := impl.ReadContent(context.Background(), pspTestEdition, pspTestProfileType, 0)
	if err != nil {
		t.Fatalf("ReadContent: %v", err)
	}
	if fake.lastMaxBytes != FileImportMaxBytes {
		t.Errorf("maxBytes = %d, want default %d", fake.lastMaxBytes, FileImportMaxBytes)
	}
	if fake.lastReadContent != pspTestPath {
		t.Errorf("path = %q, want %q", fake.lastReadContent, pspTestPath)
	}
	if got.ContentBase64 != pspTestContentB64() || got.SizeBytes != int64(len(pspTestContent)) || got.ContentSHA256 != pspTestSHA(pspTestContent) || got.Truncated {
		t.Errorf("content = %+v", got)
	}

	// An explicit ceiling is passed through, and Truncated propagates.
	fake.readContentOut = &FileContent{SizeBytes: FileImportMaxBytes + 1, Truncated: true}
	got, err = impl.ReadContent(context.Background(), pspTestEdition, pspTestProfileType, 42)
	if err != nil {
		t.Fatalf("ReadContent truncated: %v", err)
	}
	if fake.lastMaxBytes != 42 || !got.Truncated || got.SizeBytes != FileImportMaxBytes+1 {
		t.Errorf("explicit ceiling/truncated not propagated: max=%d got=%+v", fake.lastMaxBytes, got)
	}
}

func TestPowershellProfileReadContent_AbsentIsNotFound(t *testing.T) {
	fake := &fakePowershellProfileFileClient{readContentOut: nil}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	got, err := impl.ReadContent(context.Background(), pspTestEdition, pspTestProfileType, FileImportMaxBytes)
	if err == nil {
		t.Fatal("expected not_found, got success")
	}
	if got != nil {
		t.Errorf("content must be nil on error, got %+v", got)
	}
	if !IsPowershellProfileError(err, PowershellProfileErrorNotFound) {
		t.Errorf("err = %v, want not_found", err)
	}
	if !strings.Contains(err.Error(), "cannot import: profile does not exist") {
		t.Errorf("err %q must carry the import guidance", err.Error())
	}
}

func TestPowershellProfileReadContent_FileErrorMapping(t *testing.T) {
	fake := &fakePowershellProfileFileClient{
		readContentErr: NewFileError(FileErrorPermission, "denied", nil, nil),
	}
	impl := pspNewImpl(t, fake)
	calls := 0
	var script string
	defer pspStubResolve(t, pspTestPath, "same_edition", &script, &calls)()

	_, err := impl.ReadContent(context.Background(), pspTestEdition, pspTestProfileType, FileImportMaxBytes)
	if !IsPowershellProfileError(err, PowershellProfileErrorPermissionDenied) {
		t.Errorf("err = %v, want permission_denied", err)
	}
}

// -----------------------------------------------------------------------------
// Pure helpers: SHA verify, state projection, file-error mapping
// -----------------------------------------------------------------------------

func TestVerifyPowershellProfileSHA(t *testing.T) {
	fs := pspOKFileState(strings.ToUpper(pspTestSHA(pspTestContent)))
	if err := verifyPowershellProfileSHA("create", pspTestEdition, pspTestProfileType, pspTestPath, pspTestContentB64(), fs); err != nil {
		t.Errorf("case-insensitive equal digest must pass: %v", err)
	}
	// Undecodable desired payload: verification is skipped, never guessed.
	if err := verifyPowershellProfileSHA("create", pspTestEdition, pspTestProfileType, pspTestPath, "!!!", fs); err != nil {
		t.Errorf("undecodable payload must skip verification: %v", err)
	}
	if err := verifyPowershellProfileSHA("create", pspTestEdition, pspTestProfileType, pspTestPath, pspTestContentB64(), nil); err != nil {
		t.Errorf("nil file state must skip verification: %v", err)
	}
	bad := pspOKFileState(pspTestSHA("other"))
	if err := verifyPowershellProfileSHA("update", pspTestEdition, pspTestProfileType, pspTestPath, pspTestContentB64(), bad); !IsPowershellProfileError(err, PowershellProfileErrorChecksumMismatch) {
		t.Errorf("err = %v, want checksum_mismatch", err)
	}
}

func TestStateFromPowershellProfileFile(t *testing.T) {
	fs := &FileState{Path: pspTestPath, SHA256: "abc", SizeBytes: 7, LastWriteTime: "2026-01-01T00:00:00Z"}
	st := stateFromPowershellProfileFile(PowershellProfileEditionPowershell, PowershellProfileTypeCurrentUserAllHosts, fs)
	if st.Edition != PowershellProfileEditionPowershell || st.ProfileType != PowershellProfileTypeCurrentUserAllHosts ||
		st.Path != pspTestPath || st.ContentSHA256 != "abc" || st.SizeBytes != 7 || st.LastWriteTime != "2026-01-01T00:00:00Z" {
		t.Errorf("projection = %+v", st)
	}
}

func TestMapPowershellProfileFileErr_Direct(t *testing.T) {
	ctx := map[string]string{"edition": pspTestEdition}
	if err := mapPowershellProfileFileErr("read", context.Canceled, ctx); !IsPowershellProfileError(err, PowershellProfileErrorTimeout) {
		t.Errorf("cancelled err = %v, want timeout", err)
	}
	// A windows_file error keeps its context, merged under extraCtx.
	fe := NewFileError(FileErrorPermission, "denied", nil, map[string]string{"path": pspTestPath, "edition": "powershell"})
	err := mapPowershellProfileFileErr("read", fe, ctx)
	var pe *PowershellProfileError
	if !errors.As(err, &pe) {
		t.Fatalf("errors.As failed: %v", err)
	}
	if pe.Context["path"] != pspTestPath || pe.Context["edition"] != pspTestEdition {
		t.Errorf("merged context = %v (extraCtx must win)", pe.Context)
	}
	// A FileError for another resource is not remapped by kind.
	other := NewResourceError("windows_other", string(FileErrorPermission), "denied", nil, nil)
	if err := mapPowershellProfileFileErr("read", other, ctx); !IsPowershellProfileError(err, PowershellProfileErrorUnknown) {
		t.Errorf("foreign resource err = %v, want unknown", err)
	}
}

// -----------------------------------------------------------------------------
// PowerShell script-text invariants
// -----------------------------------------------------------------------------

func TestPowershellProfileScriptInvariants(t *testing.T) {
	header := psPowershellProfileHeader

	for _, want := range []string{
		"function Classify-PowershellProfile",
		"'permission_denied'",
		"'invalid_input'",
		"'path_not_found'",
		"'not_found'",
		"function Test-PSPValidPath",
		"function Get-PSPArithmeticPath",
		"function Get-PSPTargetExe",
		"function Resolve-PowershellProfilePath",
		"$PROFILE.$prop",
		"$PROFILE.PSObject.Properties[$prop].Value",
		"'AllUsersAllHosts'",
		"'AllUsersCurrentHost'",
		"'CurrentUserAllHosts'",
		"'CurrentUserCurrentHost'",
		"-NoProfile -NonInteractive",
		"'edition_not_available'",
		"'path_resolution_failed'",
		"Microsoft.PowerShell_profile.ps1",
		"SysWOW64",
		"MyDocuments",
		"PowerShell\\7\\pwsh.exe",
		"System32\\WindowsPowerShell\\v1.0\\powershell.exe",
	} {
		if !strings.Contains(header, want) {
			t.Errorf("header missing %q", want)
		}
	}

	// Resolution precedence inside Resolve-PowershellProfilePath:
	// same-edition ($PROFILE) -> cross-edition probe -> arithmetic ->
	// typed failure. Index arithmetic on the remainder const (the body),
	// not the full header, so the classifier rows cannot vacate it.
	body := psPowershellProfileRemainder
	sameIdx := strings.Index(body, "same_edition")
	probeIdx := strings.Index(body, "cross_edition_probe")
	arithIdx := strings.Index(body, "Get-PSPArithmeticPath $Edition $ProfileType $fileName")
	failIdx := strings.Index(body, "'path_resolution_failed'")
	if sameIdx < 0 || probeIdx < 0 || arithIdx < 0 || failIdx < 0 {
		t.Fatalf("precedence markers missing (same %d, probe %d, arith %d, fail %d)", sameIdx, probeIdx, arithIdx, failIdx)
	}
	if !(sameIdx < probeIdx && probeIdx < arithIdx && arithIdx < failIdx) {
		t.Errorf("resolution precedence order wrong: same=%d probe=%d arith=%d fail=%d", sameIdx, probeIdx, arithIdx, failIdx)
	}

	// Invalid profile_type is rejected host-side before any resolution,
	// and the validated-path gate guards every emission.
	if !strings.Contains(body, "unknown profile_type") {
		t.Error("host-side invalid profile_type guard missing")
	}
	if n := strings.Count(body, "Test-PSPValidPath $"); n < 3 {
		t.Errorf("every resolution branch must pass Test-PSPValidPath, occurrences = %d", n)
	}
	// Scripts must never kill the shared persistent session (#81) in the
	// per-resource remainder.
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "exit" || strings.HasPrefix(trimmed, "exit ") {
			t.Errorf("remainder must not exit the shared session: %q", line)
		}
	}
}
