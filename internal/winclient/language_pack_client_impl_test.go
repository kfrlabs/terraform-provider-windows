// Package winclient — unit tests for LanguagePackClientImpl.
//
// Tests stub the package-level runLanguagePackPowerShell hook so no real SSH
// connection is required. Edge cases covered:
//
//	languagePackCapabilityName — FoD name synthesis
//	mapLanguagePackKind        — all branches including unknown fallback
//	LanguagePackError          — Error(), Unwrap(), Is(), sentinels, helpers
//	NewLanguagePackError       — constructor and nil cause
//	stateFromLive              — nil slices become empty, input mirrored
//	decodeLive                 — malformed data JSON
//	applyCall                  — psQuote embedding + boolean literals + prune
//	Read (happy installed)     — live payload mapped, capability synthesised
//	Read (not installed)       — installed=false -> (nil, nil) drift signal
//	Read (empty language)      — invalid_language_tag before any PS call
//	Read (invalid tag remote)  — invalid_language_tag from host validation
//	Read (not_found remote)    — swallowed? no: surfaced (only nil-data maps to nil)
//	Read (transport error)     — SSH failure -> unknown
//	Read (timeout)             — cancelled context -> unknown with hint
//	Read (no envelope)         — missing JSON
//	Read (bad JSON)            — malformed envelope
//	Read (bad data JSON)       — envelope OK but data unparseable
//	Create (happy FoD)         — input mirrored, live observed
//	Create (happy DISM source) — ViaCap false with source
//	Create (empty language)    — invalid_language_tag, no PS call
//	Create (source required)   — install_via_capability=false without source
//	Create (install_failed)    — typed error preserved
//	Create (invalid tag)       — invalid_language_tag
//	Create (quote escaping)    — psQuote doubling in script
//	Create (transport/timeout) — unknown
//	Update (happy prune)       — prune flag forwarded from remove_unused_languages
//	Update (not installed)     — not_found/not_installed normalised to not_installed
//	Update (empty language)    — invalid_language_tag
//	Update (error passthrough) — install_failed wrapped with op prefix
//	Delete (happy removed)     — nil error, optional Speech/Handwriting/OCR FoDs removed
//	Delete (idempotent)        — not_found/not_installed swallowed to nil
//	Delete (empty language)    — invalid_language_tag
//	Delete (remove_failed)     — typed error preserved
//	Delete (transport)         — unknown
//	Script invariants          — no `exit` (persistent-session kill), envelope fns present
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
// Test helpers
// ---------------------------------------------------------------------------

// newLPTestClient creates a *LanguagePackClientImpl for tests.
func newLPTestClient(t *testing.T) *LanguagePackClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "winlp01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewLanguagePackClient(c)
}

// stubLPRun replaces runLanguagePackPowerShell for the duration of a test.
func stubLPRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runLanguagePackPowerShell
	runLanguagePackPowerShell = fn
	return func() { runLanguagePackPowerShell = prev }
}

// lpOKEnvelope marshals an ok=true envelope to a newline-terminated JSON string.
func lpOKEnvelope(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("lpOKEnvelope marshal: %v", err)
	}
	return string(b) + "\n"
}

// lpErrEnvelope marshals an ok=false envelope to a newline-terminated JSON string.
func lpErrEnvelope(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("lpErrEnvelope marshal: %v", err)
	}
	return string(b) + "\n"
}

// lpLiveData returns a valid Get-LanguagePackLive payload.
func lpLiveData(tag string, installed bool) map[string]any {
	return map[string]any{
		"installed":             installed,
		"capability_name":       "Language.Basic~~~" + tag + "~0.0.1.0",
		"system_ui_language":    "en-US",
		"user_ui_languages":     []string{tag, "en-US"},
		"input_methods":         []string{"0409:00000409"},
		"speech_installed":      false,
		"handwriting_installed": false,
		"ocr_installed":         false,
		"regional_format":       tag,
		"reboot_required":       false,
	}
}

func lpMin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// Pure helpers: capability name, kind mapping, error type
// ---------------------------------------------------------------------------

func TestLanguagePackCapabilityName(t *testing.T) {
	if got := languagePackCapabilityName("fr-FR"); got != "Language.Basic~~~fr-FR~0.0.1.0" {
		t.Errorf("capability name = %q", got)
	}
}

func TestMapLanguagePackKind(t *testing.T) {
	cases := map[string]LanguagePackErrorKind{
		"not_found":                        LanguagePackErrorNotFound,
		"already_installed":                LanguagePackErrorAlreadyInstalled,
		"not_installed":                    LanguagePackErrorNotInstalled,
		"source_not_found":                 LanguagePackErrorSourceNotFound,
		"source_invalid":                   LanguagePackErrorSourceInvalid,
		"install_failed":                   LanguagePackErrorInstallFailed,
		"remove_failed":                    LanguagePackErrorRemoveFailed,
		"invalid_language_tag":             LanguagePackErrorInvalidLanguageTag,
		"invalid_input_method":             LanguagePackErrorInvalidInputMethod,
		"user_not_found":                   LanguagePackErrorUserNotFound,
		"system_locale_change_failed":      LanguagePackErrorSystemLocaleChangeFailed,
		"user_language_list_change_failed": LanguagePackErrorUserLanguageListChangeFailed,
		"reboot_required":                  LanguagePackErrorRebootRequired,
		"insufficient_privileges":          LanguagePackErrorInsufficientPrivileges,
		"capability_not_available":         LanguagePackErrorCapabilityNotAvailable,
		"insufficient_disk_space":          LanguagePackErrorInsufficientDiskSpace,
		"unknown":                          LanguagePackErrorUnknown,
		"":                                 LanguagePackErrorUnknown,
		"totally_unknown":                  LanguagePackErrorUnknown,
	}
	for in, want := range cases {
		if got := mapLanguagePackKind(in); got != want {
			t.Errorf("mapLanguagePackKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLanguagePackError_ErrorWithCause(t *testing.T) {
	cause := errors.New("transport-fail")
	e := NewLanguagePackError(LanguagePackErrorInstallFailed, "add capability failed", cause,
		map[string]string{"language": "fr-FR"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap() must return underlying cause")
	}
	msg := e.Error()
	for _, want := range []string{"install_failed", "add capability failed", "transport-fail"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() missing %q: %q", want, msg)
		}
	}
}

func TestLanguagePackError_ErrorNoCause(t *testing.T) {
	e := NewLanguagePackError(LanguagePackErrorNotFound, "gone", nil, nil)
	if strings.Contains(e.Error(), "<nil>") {
		t.Errorf("no-cause Error() leaks <nil>: %q", e.Error())
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil when no cause")
	}
}

func TestLanguagePackError_Is(t *testing.T) {
	e := NewLanguagePackError(LanguagePackErrorInstallFailed, "x", nil, nil)
	if !errors.Is(e, ErrLanguagePackInstallFailed) {
		t.Error("errors.Is(ErrLanguagePackInstallFailed) must be true")
	}
	if errors.Is(e, ErrLanguagePackNotFound) {
		t.Error("errors.Is across different kinds must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is() against a non-LanguagePackError must return false")
	}
}

func TestIsLanguagePackError(t *testing.T) {
	e := NewLanguagePackError(LanguagePackErrorInvalidLanguageTag, "bad", nil, nil)
	if !IsLanguagePackError(e, LanguagePackErrorInvalidLanguageTag) {
		t.Error("IsLanguagePackError() must be true for matching kind")
	}
	if IsLanguagePackError(e, LanguagePackErrorNotFound) {
		t.Error("IsLanguagePackError() with different kind must be false")
	}
	if IsLanguagePackError(errors.New("plain"), LanguagePackErrorInvalidLanguageTag) {
		t.Error("IsLanguagePackError() on plain error must be false")
	}
}

func TestLanguagePackError_Sentinels(t *testing.T) {
	pairs := []struct {
		s    *LanguagePackError
		kind LanguagePackErrorKind
	}{
		{ErrLanguagePackNotFound, LanguagePackErrorNotFound},
		{ErrLanguagePackAlreadyInstalled, LanguagePackErrorAlreadyInstalled},
		{ErrLanguagePackNotInstalled, LanguagePackErrorNotInstalled},
		{ErrLanguagePackSourceNotFound, LanguagePackErrorSourceNotFound},
		{ErrLanguagePackSourceInvalid, LanguagePackErrorSourceInvalid},
		{ErrLanguagePackInstallFailed, LanguagePackErrorInstallFailed},
		{ErrLanguagePackRemoveFailed, LanguagePackErrorRemoveFailed},
		{ErrLanguagePackInvalidLanguageTag, LanguagePackErrorInvalidLanguageTag},
		{ErrLanguagePackInvalidInputMethod, LanguagePackErrorInvalidInputMethod},
		{ErrLanguagePackUserNotFound, LanguagePackErrorUserNotFound},
		{ErrLanguagePackSystemLocaleChangeFailed, LanguagePackErrorSystemLocaleChangeFailed},
		{ErrLanguagePackUserLanguageListChangeFailed, LanguagePackErrorUserLanguageListChangeFailed},
		{ErrLanguagePackRebootRequired, LanguagePackErrorRebootRequired},
		{ErrLanguagePackInsufficientPrivileges, LanguagePackErrorInsufficientPrivileges},
		{ErrLanguagePackCapabilityNotAvailable, LanguagePackErrorCapabilityNotAvailable},
		{ErrLanguagePackUnknown, LanguagePackErrorUnknown},
	}
	for _, p := range pairs {
		if p.s.Kind != string(p.kind) {
			t.Errorf("sentinel kind = %q, want %q", p.s.Kind, p.kind)
		}
		if p.s.Resource != "windows_language_pack" {
			t.Errorf("sentinel resource = %q, want windows_language_pack", p.s.Resource)
		}
	}
}

func TestNewLanguagePackClient_NotNil(t *testing.T) {
	lp := newLPTestClient(t)
	if lp == nil {
		t.Fatal("NewLanguagePackClient must not return nil")
	}
	if NewWindowsLanguagePackClient(lp.c) == nil {
		t.Fatal("NewWindowsLanguagePackClient alias must not return nil")
	}
}

// ---------------------------------------------------------------------------
// stateFromLive + decodeLive
// ---------------------------------------------------------------------------

func TestStateFromLive_NilSlicesBecomeEmpty(t *testing.T) {
	in := LanguagePackInput{Language: "fr-FR", Type: "LanguagePack", InstallViaCapability: true}
	live := &languagePackLivePayload{
		Installed: true, CapabilityName: "Language.Basic~~~fr-FR~0.0.1.0",
		SystemUILanguage: "en-US", RegionalFormat: "fr-FR",
	}
	st := stateFromLive(in, live)
	if st.UserUILanguages == nil || st.InputMethods == nil {
		t.Error("nil slices must become empty, non-nil slices")
	}
	if st.Language != "fr-FR" || st.CapabilityName != "Language.Basic~~~fr-FR~0.0.1.0" {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.RegionalFormat != "fr-FR" {
		t.Errorf("RegionalFormat = %q", st.RegionalFormat)
	}
}

func TestDecodeLive_BadJSON(t *testing.T) {
	resp := &Envelope{OK: true, Data: json.RawMessage(`"not-an-object"`)}
	if _, err := decodeLive(resp, "fr-FR"); err == nil {
		t.Fatal("expected error for unparsable live payload")
	} else if !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("expected unknown kind, got: %v", err)
	}
}

func TestApplyCall_BooleansAndQuoting(t *testing.T) {
	in := LanguagePackInput{
		Language: "fr-FR", Type: "LanguagePack", Source: "",
		InstallViaCapability: true, SetAsSystemUILanguage: true,
		SetAsUserUILanguage: false, User: "", InputMethod: "",
		AddInputMethod: false, RegionalFormat: "fr-FR",
		InstallSpeech: true, InstallHandwriting: false, InstallOCR: true,
	}
	call := applyCall(in, true)
	for _, want := range []string{
		"'fr-FR'", "-ViaCap:$true", "-SetSys:$true", "-SetUser:$false",
		"-AddIM:$false", "-WantSpeech:$true", "-WantHW:$false", "-WantOCR:$true",
		"-Prune:$true",
	} {
		if !strings.Contains(call, want) {
			t.Errorf("applyCall missing %q in %q", want, call)
		}
	}
	pruneFalse := applyCall(in, false)
	if !strings.Contains(pruneFalse, "-Prune:$false") {
		t.Errorf("prune=false must render -Prune:$false, got %q", pruneFalse)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestLanguagePackRead_HappyPath_Installed(t *testing.T) {
	var captured string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	st, err := lp.Read(context.Background(), "fr-FR")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state for installed pack")
	}
	if st.Language != "fr-FR" {
		t.Errorf("Language = %q", st.Language)
	}
	if !st.Installed {
		t.Error("Installed must be true")
	}
	if st.CapabilityName != "Language.Basic~~~fr-FR~0.0.1.0" {
		t.Errorf("CapabilityName = %q", st.CapabilityName)
	}
	if st.SystemUILanguage != "en-US" {
		t.Errorf("SystemUILanguage = %q", st.SystemUILanguage)
	}
	if len(st.UserUILanguages) != 2 || st.UserUILanguages[0] != "fr-FR" {
		t.Errorf("UserUILanguages = %v", st.UserUILanguages)
	}
	if !strings.Contains(captured, "'fr-FR'") {
		t.Errorf("script missing psQuote'd tag 'fr-FR'")
	}
	if !strings.Contains(captured, "Read-LanguagePack") {
		t.Errorf("script must invoke Read-LanguagePack")
	}
}

func TestLanguagePackRead_NotInstalled_NilNil(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpOKEnvelope(t, lpLiveData("fr-FR", false)), "", nil
	})()
	lp := newLPTestClient(t)
	st, err := lp.Read(context.Background(), "fr-FR")
	if err != nil {
		t.Fatalf("Read not-installed: %v", err)
	}
	if st != nil {
		t.Errorf("not-installed must return (nil, nil), got %+v", st)
	}
}

func TestLanguagePackRead_EmptyLanguage(t *testing.T) {
	called := false
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()
	lp := newLPTestClient(t)
	for _, tag := range []string{"", "   "} {
		if _, err := lp.Read(context.Background(), tag); !IsLanguagePackError(err, LanguagePackErrorInvalidLanguageTag) {
			t.Errorf("tag %q: expected invalid_language_tag, got %v", tag, err)
		}
	}
	if called {
		t.Error("empty tag must fail before any PS call")
	}
}

func TestLanguagePackRead_InvalidTagRemote(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpErrEnvelope(t, "invalid_language_tag", "Invalid BCP-47 language tag: xx"), "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Read(context.Background(), "xx"); !IsLanguagePackError(err, LanguagePackErrorInvalidLanguageTag) {
		t.Errorf("expected invalid_language_tag, got %v", err)
	}
}

func TestLanguagePackRead_TransportError(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "stdout-junk", "stderr-junk", fmt.Errorf("ssh: tcp reset")
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Read(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("transport error must map to unknown, got %v", err)
	}
}

func TestLanguagePackRead_Timeout(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.Canceled
	})()
	lp := newLPTestClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := lp.Read(ctx, "fr-FR")
	if !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Fatalf("timeout must map to unknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "fr-FR") {
		t.Errorf("timeout error should reference the language tag: %v", err)
	}
}

func TestLanguagePackRead_NoEnvelope(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "WARNING: nothing\nno json here\n", "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Read(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("missing envelope must map to unknown, got %v", err)
	}
}

func TestLanguagePackRead_MalformedJSON(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "{not:valid,json}\n", "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Read(context.Background(), "fr-FR"); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestLanguagePackRead_UnparsableDataField(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{"ok": true, "data": "not-an-object"})
		return string(b) + "\n", "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Read(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("unparsable data must map to unknown, got %v", err)
	}
}

func TestLanguagePackRead_InsufficientPrivileges(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpErrEnvelope(t, "insufficient_privileges", "Access is denied"), "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Read(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorInsufficientPrivileges) {
		t.Errorf("expected insufficient_privileges, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestLanguagePackCreate_HappyPath_FoD(t *testing.T) {
	var captured string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	st, err := lp.Create(context.Background(), LanguagePackInput{
		Language: "fr-FR", Type: "LanguagePack", InstallViaCapability: true,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st == nil || !st.Installed {
		t.Fatalf("expected installed state, got %+v", st)
	}
	if st.Language != "fr-FR" || st.Type != "LanguagePack" {
		t.Errorf("input not mirrored: %+v", st)
	}
	if !st.InstallViaCapability {
		t.Error("InstallViaCapability must mirror input true")
	}
	for _, want := range []string{"Invoke-LanguagePackApply", "'fr-FR'", "-ViaCap:$true", "-Prune:$false"} {
		if !strings.Contains(captured, want) {
			t.Errorf("create script missing %q", want)
		}
	}
}

func TestLanguagePackCreate_HappyPath_DISMSource(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpOKEnvelope(t, lpLiveData("de-DE", true)), "", nil
	})()
	lp := newLPTestClient(t)
	st, err := lp.Create(context.Background(), LanguagePackInput{
		Language: "de-DE", Type: "LanguagePack",
		InstallViaCapability: false, Source: `D:\LangPacks\de-DE.cab`,
	})
	if err != nil {
		t.Fatalf("Create DISM: %v", err)
	}
	if st.Source != `D:\LangPacks\de-DE.cab` {
		t.Errorf("Source not mirrored: %q", st.Source)
	}
}

func TestLanguagePackCreate_EmptyLanguage(t *testing.T) {
	called := false
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Create(context.Background(), LanguagePackInput{}); !IsLanguagePackError(err, LanguagePackErrorInvalidLanguageTag) {
		t.Errorf("expected invalid_language_tag, got %v", err)
	}
	if called {
		t.Error("empty language must fail before any PS call")
	}
}

func TestLanguagePackCreate_SourceRequired(t *testing.T) {
	called := false
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{
		Language: "fr-FR", InstallViaCapability: false, Source: "",
	})
	if !IsLanguagePackError(err, LanguagePackErrorSourceNotFound) {
		t.Errorf("expected source_not_found, got %v", err)
	}
	if called {
		t.Error("missing source must fail before any PS call")
	}
}

func TestLanguagePackCreate_InstallFailed(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpErrEnvelope(t, "install_failed", "Add-WindowsCapability failed: 0x800f081f"), "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true})
	if !IsLanguagePackError(err, LanguagePackErrorInstallFailed) {
		t.Errorf("expected install_failed, got %v", err)
	}
	if !strings.Contains(err.Error(), "language_pack create") {
		t.Errorf("create error should carry the op prefix, got: %v", err)
	}
}

func TestLanguagePackCreate_CapabilityNotAvailable(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpErrEnvelope(t, "capability_not_available", "source files could not be found (0x800f081f)"), "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true})
	if !IsLanguagePackError(err, LanguagePackErrorCapabilityNotAvailable) {
		t.Errorf("expected capability_not_available, got %v", err)
	}
}

func TestLanguagePackCreate_InvalidTag(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpErrEnvelope(t, "invalid_language_tag", "Invalid BCP-47 language tag"), "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{Language: "xx", InstallViaCapability: true})
	if !IsLanguagePackError(err, LanguagePackErrorInvalidLanguageTag) {
		t.Errorf("expected invalid_language_tag, got %v", err)
	}
}

func TestLanguagePackCreate_QuoteEscaping(t *testing.T) {
	var captured string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{
		Language: "fr-FR", InstallViaCapability: false,
		Source: `D:\it's\fr-FR.cab`,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !strings.Contains(captured, "it''s") {
		t.Errorf("single quote in source must be doubled (first 300 chars): %q",
			captured[:lpMin(len(captured), 300)])
	}
}

func TestLanguagePackCreate_TransportError(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "boom", fmt.Errorf("ssh: connection reset")
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true})
	if !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("transport error must map to unknown, got %v", err)
	}
}

func TestLanguagePackCreate_Timeout(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.DeadlineExceeded
	})()
	lp := newLPTestClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Nanosecond)
	_, err := lp.Create(ctx, LanguagePackInput{Language: "fr-FR", InstallViaCapability: true})
	if !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("timeout must map to unknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "10+ minutes") {
		t.Errorf("timeout hint should mention long installs, got: %v", err)
	}
}

func TestLanguagePackCreate_BadPayload(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		b, _ := json.Marshal(map[string]any{"ok": true, "data": 42})
		return string(b) + "\n", "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true})
	if !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("bad payload must map to unknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestLanguagePackUpdate_HappyPath_PruneForwarded(t *testing.T) {
	var captured string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	st, err := lp.Update(context.Background(), LanguagePackInput{
		Language: "fr-FR", Type: "LanguagePack", InstallViaCapability: true,
		RemoveUnusedLanguages: true, RegionalFormat: "fr-FR",
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.RegionalFormat != "fr-FR" {
		t.Errorf("unexpected state: %+v", st)
	}
	if !strings.Contains(captured, "-Prune:$true") {
		t.Errorf("remove_unused_languages=true must render -Prune:$true")
	}
}

func TestLanguagePackUpdate_NoPrune(t *testing.T) {
	var captured string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Update(context.Background(), LanguagePackInput{Language: "fr-FR"}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !strings.Contains(captured, "-Prune:$false") {
		t.Errorf("default must render -Prune:$false")
	}
}

func TestLanguagePackUpdate_EmptyLanguage(t *testing.T) {
	lp := newLPTestClient(t)
	if _, err := lp.Update(context.Background(), LanguagePackInput{}); !IsLanguagePackError(err, LanguagePackErrorInvalidLanguageTag) {
		t.Errorf("expected invalid_language_tag, got %v", err)
	}
}

func TestLanguagePackUpdate_NotInstalledNormalised(t *testing.T) {
	for _, kind := range []string{"not_found", "not_installed"} {
		defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return lpErrEnvelope(t, kind, "pack is not installed"), "", nil
		})()
		lp := newLPTestClient(t)
		_, err := lp.Update(context.Background(), LanguagePackInput{Language: "fr-FR"})
		if !IsLanguagePackError(err, LanguagePackErrorNotInstalled) {
			t.Errorf("kind %q must normalise to not_installed, got %v", kind, err)
		}
	}
}

func TestLanguagePackUpdate_ErrorPassthrough(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpErrEnvelope(t, "install_failed", "optional capability failed"), "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Update(context.Background(), LanguagePackInput{Language: "fr-FR"})
	if !IsLanguagePackError(err, LanguagePackErrorInstallFailed) {
		t.Errorf("expected install_failed, got %v", err)
	}
	if !strings.Contains(err.Error(), "language_pack update") {
		t.Errorf("update error should carry the op prefix, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestLanguagePackDelete_HappyPath(t *testing.T) {
	var captured string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return lpOKEnvelope(t, map[string]any{"removed": true, "installed": false, "reason": "removed", "language": "fr-FR"}), "", nil
	})()
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "fr-FR"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for _, want := range []string{"Remove-LanguagePack", "'fr-FR'"} {
		if !strings.Contains(captured, want) {
			t.Errorf("delete script missing %q", want)
		}
	}
}

func TestLanguagePackDelete_Idempotent_MissingPack(t *testing.T) {
	for _, kind := range []string{"not_found", "not_installed"} {
		defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return lpErrEnvelope(t, kind, "not installed"), "", nil
		})()
		lp := newLPTestClient(t)
		if err := lp.Delete(context.Background(), "fr-FR"); err != nil {
			t.Errorf("kind %q must be a silent no-op, got %v", kind, err)
		}
	}
}

func TestLanguagePackDelete_EmptyLanguage(t *testing.T) {
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "  "); !IsLanguagePackError(err, LanguagePackErrorInvalidLanguageTag) {
		t.Errorf("expected invalid_language_tag, got %v", err)
	}
}

func TestLanguagePackDelete_RemoveFailed(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpErrEnvelope(t, "remove_failed", "Refusing to remove the active system UI language"), "", nil
	})()
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorRemoveFailed) {
		t.Errorf("expected remove_failed, got %v", err)
	}
}

func TestLanguagePackDelete_TransportError(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", fmt.Errorf("connection refused")
	})()
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("transport error must map to unknown, got %v", err)
	}
}

func TestLanguagePackDelete_MissingEnvelope(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "no json here\n", "", nil
	})()
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "fr-FR"); err == nil {
		t.Fatal("expected error for missing JSON envelope")
	}
}

// ---------------------------------------------------------------------------
// #556 post-conditions
// ---------------------------------------------------------------------------

// Fake live payload installed=false after Add must fail as install_failed
// (Go-side defence in depth behind the script postcheck) on both Create
// and Update.
func TestLanguagePackApply_NotInstalledAfterApply556(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpOKEnvelope(t, lpLiveData("fr-FR", false)), "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true}); !IsLanguagePackError(err, LanguagePackErrorInstallFailed) {
		t.Errorf("Create with installed=false live payload must be install_failed, got %v", err)
	}
	if _, err := lp.Update(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true}); !IsLanguagePackError(err, LanguagePackErrorInstallFailed) {
		t.Errorf("Update with installed=false live payload must be install_failed, got %v", err)
	}
}

// #652: requested Speech/OCR optionals absent from the live payload must
// fail Create as install_failed naming the missing capabilities (delete-
// side naming convention), while an unrequested optional (handwriting
// here) is never required nor named.
func TestLanguagePackCreate_RequestedOptionalsMissing652(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		// Installed Basic pack, but every optional flag is false.
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Create(context.Background(), LanguagePackInput{
		Language: "fr-FR", InstallViaCapability: true,
		InstallSpeech: true, InstallOCR: true,
	})
	if !IsLanguagePackError(err, LanguagePackErrorInstallFailed) {
		t.Fatalf("expected install_failed for requested-but-absent optionals, got %v", err)
	}
	for _, want := range []string{
		"Language.Speech~~~fr-FR~0.0.1.0",
		"Language.OCR~~~fr-FR~0.0.1.0",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("create error must name missing capability %q, got: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "Language.Handwriting~~~fr-FR") {
		t.Errorf("unrequested handwriting must not be named as missing, got: %v", err)
	}
	var lpe *LanguagePackError
	if !errors.As(err, &lpe) {
		t.Fatalf("expected a LanguagePackError, got %T", err)
	}
	if lpe.Context["phase"] != "postcheck" {
		t.Errorf("context phase = %q, want postcheck (context %v)", lpe.Context["phase"], lpe.Context)
	}
	if !strings.Contains(lpe.Context["capability"], "Language.Speech~~~fr-FR~0.0.1.0") {
		t.Errorf("context capability must name the missing capabilities, got %v", lpe.Context)
	}
}

// #652: the same requested-optional post-condition guards Update.
func TestLanguagePackUpdate_RequestedOptionalsMissing652(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	_, err := lp.Update(context.Background(), LanguagePackInput{
		Language: "fr-FR", InstallViaCapability: true,
		InstallSpeech: true, InstallHandwriting: true,
	})
	if !IsLanguagePackError(err, LanguagePackErrorInstallFailed) {
		t.Fatalf("expected install_failed for requested-but-absent optionals, got %v", err)
	}
	for _, want := range []string{
		"Language.Speech~~~fr-FR~0.0.1.0",
		"Language.Handwriting~~~fr-FR~0.0.1.0",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("update error must name missing capability %q, got: %v", want, err)
		}
	}
}

// #652: optionals that were not requested are never required -- absent
// speech/handwriting/OCR live flags still converge on Create and Update.
func TestLanguagePackApply_UnrequestedOptionalsAbsent652(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	if _, err := lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true}); err != nil {
		t.Fatalf("Create with unrequested absent optionals must succeed, got %v", err)
	}
	if _, err := lp.Update(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true}); err != nil {
		t.Fatalf("Update with unrequested absent optionals must succeed, got %v", err)
	}
}

// #652: requested optionals that are live converge normally.
func TestLanguagePackApply_RequestedOptionalsPresent652(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		data := lpLiveData("fr-FR", true)
		data["speech_installed"] = true
		data["handwriting_installed"] = true
		data["ocr_installed"] = true
		return lpOKEnvelope(t, data), "", nil
	})()
	lp := newLPTestClient(t)
	in := LanguagePackInput{
		Language: "fr-FR", InstallViaCapability: true,
		InstallSpeech: true, InstallHandwriting: true, InstallOCR: true,
	}
	st, err := lp.Create(context.Background(), in)
	if err != nil {
		t.Fatalf("Create with requested optionals present must succeed, got %v", err)
	}
	if st == nil || !st.SpeechInstalled || !st.HandwritingInstalled || !st.OCRInstalled {
		t.Errorf("expected all optional live flags mirrored, got %+v", st)
	}
	if _, err := lp.Update(context.Background(), in); err != nil {
		t.Fatalf("Update with requested optionals present must succeed, got %v", err)
	}
}

// Delete payload reporting still-installed=true must fail as remove_failed.
func TestLanguagePackDelete_StillInstalled556(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpOKEnvelope(t, map[string]any{"removed": true, "installed": true, "reason": "removed", "language": "fr-FR"}), "", nil
	})()
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorRemoveFailed) {
		t.Errorf("Delete with installed=true payload must be remove_failed, got %v", err)
	}
}

// Delete payload WITHOUT the post-check `installed` flag (non-null
// payload) must be a typed `unknown` error, not silently decoded to
// converged=false (#556 LOW6).
func TestLanguagePackDelete_MissingInstalledFlag556(t *testing.T) {
	defer stubLPRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return lpOKEnvelope(t, map[string]any{"removed": true, "reason": "removed", "language": "fr-FR"}), "", nil
	})()
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "fr-FR"); !IsLanguagePackError(err, LanguagePackErrorUnknown) {
		t.Errorf("Delete with payload missing `installed` must be unknown, got %v", err)
	}
}

// Script-content pins (#556): apply postcheck Emit-Err before Emit-OK $live,
// delete collects optional/DISM failures (no bare catch{} left in the
// delete body) and post-delete-verifies, and both DISM match sites require
// the LanguagePack token in addition to the tag substring.
func TestLanguagePackScripts_PostConditions556(t *testing.T) {
	postIdx := strings.Index(psLanguagePackApplyBody, "phase = 'postcheck'")
	emitIdx := strings.Index(psLanguagePackApplyBody, "Emit-OK $live")
	if postIdx < 0 || emitIdx < 0 || postIdx > emitIdx {
		t.Errorf("apply body must Emit-Err install_failed/postcheck before Emit-OK $live (post=%d emit=%d)", postIdx, emitIdx)
	}
	if !strings.Contains(psLanguagePackApplyBody, "Emit-Err 'install_failed'") {
		t.Error("apply postcheck must emit install_failed")
	}

	if strings.Contains(psLanguagePackDeleteBody, "catch {}") {
		t.Error("delete body must not swallow failures with bare catch{} (#556)")
	}
	for _, want := range []string{"$removeFailures +=", "Emit-Err 'remove_failed'", "phase = 'postcheck'", "Get-LanguagePackLive -Tag $Tag"} {
		if !strings.Contains(psLanguagePackDeleteBody, want) {
			t.Errorf("delete body is missing %q (#556)", want)
		}
	}
	delPostIdx := strings.Index(psLanguagePackDeleteBody, "phase = 'postcheck'")
	delEmitIdx := strings.Index(psLanguagePackDeleteBody, "Emit-OK ([ordered]@{ removed = [bool]$removed")
	if delPostIdx < 0 || delEmitIdx < 0 || delPostIdx > delEmitIdx {
		t.Errorf("delete postcheck must precede the success Emit-OK (post=%d emit=%d)", delPostIdx, delEmitIdx)
	}

	// Retry-leak restructure (#556 MEDIUM 2): the optional-FoD and DISM
	// cleanup loops run BEFORE the not-installed early Emit-OK, so a
	// retry with the Basic capability already gone still converges
	// residue instead of leaking it behind an early success. Enumerations
	// feed the failure collectors with -ErrorAction Stop (no reachable-
	// only catch via SilentlyContinue).
	earlyIdx := strings.Index(psLanguagePackDeleteBody, "reason = 'not_installed'")
	if earlyIdx < 0 {
		t.Fatal("delete body is missing the not-installed early Emit-OK")
	}
	for _, marker := range []string{
		"$opt in @('Language.Speech~~~'",
		"Remove-WindowsPackage -Online -PackageName $p.PackageName",
		"$cap = Get-WindowsCapability -Online -Name $capName -ErrorAction Stop",
		"$oc = Get-WindowsCapability -Online -Name $opt -ErrorAction Stop",
	} {
		idx := strings.Index(psLanguagePackDeleteBody, marker)
		if idx < 0 || idx > earlyIdx {
			t.Errorf("cleanup marker %q (idx %d) must appear before the not-installed early Emit-OK (idx %d) (#556 MEDIUM 2)", marker, idx, earlyIdx)
		}
	}
	if strings.Contains(psLanguagePackDeleteBody, "SilentlyContinue") {
		t.Error("delete body enumerations must use -ErrorAction Stop inside collecting try blocks, no SilentlyContinue remains (#556 MEDIUM 2)")
	}

	// Exact-names DISM postcheck + optional-flag postcheck (#556 MEDIUM 3):
	// removed DISM names are collected and re-enumerated by exact name;
	// speech/handwriting/ocr live flags gate the success return.
	for _, want := range []string{
		"$removedDisms += [string]$p.PackageName",
		"$removedDisms.Count -gt 0",
		"$pkgsAfter = Get-WindowsPackage -Online -ErrorAction Stop",
		"$stillPresent",
		"$liveAfter['speech_installed']",
		"$liveAfter['handwriting_installed']",
		"$liveAfter['ocr_installed']",
	} {
		if !strings.Contains(psLanguagePackDeleteBody, want) {
			t.Errorf("delete body is missing %q (#556 MEDIUM 3 postcheck)", want)
		}
	}
	postRegion := psLanguagePackDeleteBody[strings.Index(psLanguagePackDeleteBody, "$liveAfter = Get-LanguagePackLive"):]
	for _, want := range []string{"speech_installed", "handwriting_installed", "ocr_installed", "removedDisms"} {
		if !strings.Contains(postRegion, want) {
			t.Errorf("delete postcheck region is missing %q (#556 MEDIUM 3)", want)
		}
	}

	// The `installed` post-check flag is present on BOTH success Emit-OK
	// sites (#556 LOW6 script pin).
	for _, want := range []string{
		"@{ removed = $false; installed = $false; reason = 'not_installed'",
		"@{ removed = [bool]$removed; installed = [bool]$liveAfter['installed']; reason = 'removed'",
	} {
		if !strings.Contains(psLanguagePackDeleteBody, want) {
			t.Errorf("delete body success payload is missing %q (#556 LOW6)", want)
		}
	}

	narrowed := "($_.PackageName -like ('*' + $Tag + '*')) -and ($_.PackageName -like '*Language*Pack*')"
	if !strings.Contains(psLanguagePackRemainder, narrowed) {
		t.Error("Get-LanguagePackLive DISM match must require tag AND Language*Pack token (#556 MEDIUM 3)")
	}
	if !strings.Contains(psLanguagePackDeleteBody, narrowed) {
		t.Error("delete DISM match must require tag AND Language*Pack token (#556 MEDIUM 3)")
	}
}

// Script-content pins (#652): the apply post-check keeps the Basic
// installed check first, then requires each requested optional's live
// flag ($WantSpeech/$WantHW/$WantOCR), naming missing capabilities with
// the delete-side Language.<Kind>~~~<tag>~0.0.1.0 convention, all before
// the success Emit-OK $live.
func TestLanguagePackScripts_PostConditions652(t *testing.T) {
	for _, want := range []string{
		"if ($WantSpeech -and -not $live['speech_installed'])",
		"if ($WantHW -and -not $live['handwriting_installed'])",
		"if ($WantOCR -and -not $live['ocr_installed'])",
		"'Language.Speech~~~' + $Tag + '~0.0.1.0'",
		"'Language.Handwriting~~~' + $Tag + '~0.0.1.0'",
		"'Language.OCR~~~' + $Tag + '~0.0.1.0'",
		"$missingOpt",
	} {
		if !strings.Contains(psLanguagePackApplyBody, want) {
			t.Errorf("apply body is missing %q (#652)", want)
		}
	}
	basicIdx := strings.Index(psLanguagePackApplyBody, "if (-not $live['installed'])")
	speechIdx := strings.Index(psLanguagePackApplyBody, "if ($WantSpeech -and -not $live['speech_installed'])")
	hwIdx := strings.Index(psLanguagePackApplyBody, "if ($WantHW -and -not $live['handwriting_installed'])")
	ocrIdx := strings.Index(psLanguagePackApplyBody, "if ($WantOCR -and -not $live['ocr_installed'])")
	emitIdx := strings.Index(psLanguagePackApplyBody, "Emit-OK $live")
	if basicIdx < 0 || speechIdx < 0 || hwIdx < 0 || ocrIdx < 0 || emitIdx < 0 {
		t.Fatalf("apply body is missing post-check markers (basic=%d speech=%d hw=%d ocr=%d emit=%d)", basicIdx, speechIdx, hwIdx, ocrIdx, emitIdx)
	}
	if basicIdx >= speechIdx || speechIdx >= hwIdx || hwIdx >= ocrIdx || ocrIdx >= emitIdx {
		t.Errorf("Basic check must be first, then requested optionals, then Emit-OK $live (basic=%d speech=%d hw=%d ocr=%d emit=%d)", basicIdx, speechIdx, hwIdx, ocrIdx, emitIdx)
	}
	// The missing-optionals failure is an install_failed postcheck emit
	// between the Basic check and the success envelope.
	postRegion := psLanguagePackApplyBody[speechIdx:emitIdx]
	if !strings.Contains(postRegion, "Emit-Err 'install_failed'") || !strings.Contains(postRegion, "phase = 'postcheck'") {
		t.Error("missing-optionals failure must Emit-Err install_failed with phase=postcheck before Emit-OK $live (#652)")
	}
}

// ---------------------------------------------------------------------------
// Script invariants (persistent-session safety)
// ---------------------------------------------------------------------------

func TestLanguagePackScripts_NoExit(t *testing.T) {
	var scripts []string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		scripts = append(scripts, script)
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	_, _ = lp.Read(context.Background(), "fr-FR")
	_, _ = lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true})
	_, _ = lp.Update(context.Background(), LanguagePackInput{Language: "fr-FR"})
	_ = lp.Delete(context.Background(), "fr-FR")
	for i, s := range scripts {
		lower := strings.ToLower(s)
		if strings.Contains(lower, "\nexit ") || strings.Contains(lower, "\nexit\n") || strings.HasSuffix(lower, "\nexit") {
			t.Errorf("script %d must never invoke `exit` (kills the persistent session)", i)
		}
	}
	for _, s := range scripts {
		if !strings.Contains(s, "Emit-OK") || !strings.Contains(s, "Emit-Err") {
			t.Error("every script must embed the Emit-OK/Emit-Err envelope helpers")
			break
		}
	}
}

func TestLanguagePackDelete_RemovesOptionalFoDs(t *testing.T) {
	var captured string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return lpOKEnvelope(t, map[string]any{"removed": true, "installed": false, "reason": "removed", "language": "fr-FR"}), "", nil
	})()
	lp := newLPTestClient(t)
	if err := lp.Delete(context.Background(), "fr-FR"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for _, want := range []string{"Language.Speech~~~", "Language.Handwriting~~~", "Language.OCR~~~"} {
		if !strings.Contains(captured, want) {
			t.Errorf("delete script must remove optional FoD %q", want)
		}
	}
}

// TestLanguagePackScripts_RegionalFormatFromRegistry (F05): the live read
// and the apply compare must NOT use Get-Culture, which the shared
// InvariantCulture prelude pin renders empty inside provider sessions.
// Both must read HKCU:\Control Panel\International\LocaleName, the store
// Set-Culture writes.
func TestLanguagePackScripts_RegionalFormatFromRegistry(t *testing.T) {
	var scripts []string
	defer stubLPRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		scripts = append(scripts, script)
		return lpOKEnvelope(t, lpLiveData("fr-FR", true)), "", nil
	})()
	lp := newLPTestClient(t)
	_, _ = lp.Read(context.Background(), "fr-FR")
	_, _ = lp.Create(context.Background(), LanguagePackInput{Language: "fr-FR", InstallViaCapability: true, RegionalFormat: "fr-FR"})
	_, _ = lp.Update(context.Background(), LanguagePackInput{Language: "fr-FR", RegionalFormat: "fr-FR"})
	if len(scripts) != 3 {
		t.Fatalf("expected 3 captured scripts, got %d", len(scripts))
	}
	for i, s := range scripts {
		if !strings.Contains(s, `HKCU:\Control Panel\International`) || !strings.Contains(s, "LocaleName") {
			t.Errorf("script %d must read regional_format from HKCU International LocaleName", i)
		}
	}
	for i, s := range scripts {
		if strings.Contains(s, "(Get-Culture") {
			t.Errorf("script %d must not invoke Get-Culture (empty under the InvariantCulture prelude pin)", i)
		}
	}
}
