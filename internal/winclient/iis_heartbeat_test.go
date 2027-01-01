package winclient

// Unit tests for the F14 heartbeat-file phase markers (2026-12-12,
// campagne acc-cycles 2612120534): sanitisation, script shape (markers
// present, ordered, success deletion, no stdout), filename uniqueness,
// and Go-side last_phase parsing/attach (present/absent/unreadable,
// probe timeout). Strictly diagnostic: no retry-after-timeout anywhere.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// stubIISHeartbeatProbe replaces the post-timeout probe with a fixed
// (phase, ts) answer and no transport use, so existing call-count tests
// stay deterministic. Production code must never stub it.
func stubIISHeartbeatProbe(phase, ts string) func() {
	prev := iisHeartbeatProbeRun
	iisHeartbeatProbeRun = func(context.Context, *Client, string) (string, string) {
		return phase, ts
	}
	return func() { iisHeartbeatProbeRun = prev }
}

// ---------------------------------------------------------------------------
// Sanitisation (site name is user input: strict [A-Za-z0-9_-])
// ---------------------------------------------------------------------------

// isHeartbeatTokenRune reports whether r is in the strict [A-Za-z0-9_-]
// heartbeat token alphabet.
func isHeartbeatTokenRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return r == '-' || r == '_'
}

func TestSanitizeIISHeartbeatToken_Hostile(t *testing.T) {
	for _, in := range []string{
		`..\..\foo`,          // path traversal
		"..",                 // parent dir
		"a/b",                // separator
		"a`b",                // backtick
		"a$(b)",              // subexpression
		"${env:TEMP}\\x",     // variable + separator
		"tfacc-2612120534-a", // looks legit, still normalised
		"hébreu-דוגמה29",     // unicode host headers collapse
		"a b.c:d",            // space/dot/colon
		"",                   // empty
	} {
		got := sanitizeIISHeartbeatToken(in, 32)
		for _, r := range got {
			if !isHeartbeatTokenRune(r) {
				t.Errorf("sanitize(%q) = %q: rune %q outside [A-Za-z0-9_-]", in, got, r)
			}
		}
		for _, bad := range []string{"/", "\\", ".", "`", "$", "(", ")", ":", " "} {
			if strings.Contains(got, bad) {
				t.Errorf("sanitize(%q) = %q: still contains %q", in, got, bad)
			}
		}
		if got == "" {
			t.Errorf("sanitize(%q) must never be empty", in)
		}
	}
	if got := sanitizeIISHeartbeatToken("web", 32); got != "web" {
		t.Errorf("plain token must pass through, got %q", got)
	}
	if got := sanitizeIISHeartbeatToken(strings.Repeat("a", 100), 32); len(got) > 32 {
		t.Errorf("token must be truncated, got len %d", len(got))
	}
}

func TestIISHeartbeatFileName_Shape(t *testing.T) {
	t.Setenv("TFACC_RUN_ID", "2612120534")
	a := iisHeartbeatFileName("create", "web")
	b := iisHeartbeatFileName("create", "web")
	if !strings.HasPrefix(a, "tfacc-2612120534-create-web-") || !strings.HasSuffix(a, ".phase") {
		t.Errorf("unexpected heartbeat file name shape: %q", a)
	}
	if a == b {
		t.Errorf("two calls must get unique names, both %q", a)
	}
	hostile := iisHeartbeatFileName("delete", `..\..\foo`)
	if strings.Contains(hostile, `\`) || strings.Contains(hostile, "..") || strings.Contains(hostile, "/") {
		t.Errorf("hostile site must be sanitised in the file name: %q", hostile)
	}
	if strings.ContainsAny(a, `/\`) || strings.Contains(a, "..") {
		t.Errorf("file name must be a flat token: %q", a)
	}
}

func TestIISHeartbeatRunID_Fallback(t *testing.T) {
	t.Setenv("TFACC_RUN_ID", "")
	t.Setenv("RUN_ID", "")
	if got := iisHeartbeatRunID(); got != "norun" {
		t.Errorf("unset run id must fall back to norun, got %q", got)
	}
	t.Setenv("TFACC_RUN_ID", `..\..\2612120534`)
	if got := iisHeartbeatRunID(); strings.ContainsAny(got, `/\.`) {
		t.Errorf("run id must be sanitised, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// Prelude/trailer properties (file-only, best-effort, success deletion)
// ---------------------------------------------------------------------------

func TestIISHeartbeatPrelude_Trailer_Properties(t *testing.T) {
	t.Setenv("TFACC_RUN_ID", "2612120534")
	prelude, fileName := iisHeartbeatPrelude("create", "web site.test-1_x")
	trailer := iisHeartbeatTrailer()
	if !strings.Contains(prelude, "Join-Path $env:TEMP") {
		t.Error("prelude must build the phase file under $env:TEMP")
	}
	if !strings.Contains(prelude, "function Write-Heartbeat") {
		t.Error("prelude must define the Write-Heartbeat helper")
	}
	if !strings.Contains(prelude, "Write-Heartbeat 'header'") {
		t.Error("prelude must record the header phase")
	}
	if !strings.Contains(prelude, "'tfacc-2612120534-create-web_site_test-1_x-") {
		t.Errorf("prelude must carry the sanitised psQuote'd file name, got:\n%s", prelude)
	}
	if !strings.Contains(prelude, fileName) {
		t.Error("prelude must reference the returned file name")
	}
	if !strings.Contains(trailer, "Write-Heartbeat 'envelope'") {
		t.Error("trailer must record the envelope phase")
	}
	if !strings.Contains(trailer, "Remove-Item -Path $HeartbeatFile -Force") {
		t.Error("trailer must delete the phase file on success (zero residue)")
	}
	for _, snippet := range []string{prelude, trailer} {
		if strings.Contains(snippet, "Write-Output") || strings.Contains(snippet, "Console::Out") {
			t.Errorf("heartbeat snippets must be file-only, never stdout:\n%s", snippet)
		}
		if !strings.Contains(snippet, "catch {}") {
			t.Errorf("heartbeat snippets must be best-effort (try/catch, never fail the op):\n%s", snippet)
		}
	}
}

// ---------------------------------------------------------------------------
// Probe script shape: read-only (Test-Path + Get-Content only)
// ---------------------------------------------------------------------------

func TestIISHeartbeat_ProbeScript_ReadOnly(t *testing.T) {
	script := iisHeartbeatProbeScript("tfacc-2612120534-create-web-abc123.phase")
	for _, want := range []string{"Test-Path", "Get-Content"} {
		if !strings.Contains(script, want) {
			t.Errorf("probe script must contain %q, got:\n%s", want, script)
		}
	}
	for _, forbidden := range []string{"Remove-Item", "Set-", "New-", "exit", "Add-Content"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("probe script must be read-only, found %q in:\n%s", forbidden, script)
		}
	}
}

// ---------------------------------------------------------------------------
// Parsing of the probe output
// ---------------------------------------------------------------------------

func TestParseIISHeartbeatLastPhase(t *testing.T) {
	cases := []struct {
		name      string
		out       string
		wantPhase string
		wantTS    string
	}{
		{"phase with ts", "phase=verify ts=2026-12-12T00:00:00.0000000+00:00\n", "verify", "2026-12-12T00:00:00.0000000+00:00"},
		{"crlf", "phase=mutate ts=2026-12-12T00:00:00Z\r\n", "mutate", "2026-12-12T00:00:00Z"},
		{"last wins", "phase=get ts=t1\nphase=save ts=t2\n", "save", "t2"},
		{"absent", "HEARTBEAT:ABSENT\n", "absent", ""},
		{"unreadable", "HEARTBEAT:UNREADABLE\n", "unreadable", ""},
		{"garbage", "no JSON envelope\n", "unreadable", ""},
		{"empty", "", "unreadable", ""},
		{"envelope-shaped noise never forges a phase", "{\"ok\":true}\n", "unreadable", ""},
	}
	for _, tc := range cases {
		phase, ts := parseIISHeartbeatLastPhase(tc.out)
		if phase != tc.wantPhase || ts != tc.wantTS {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.name, phase, ts, tc.wantPhase, tc.wantTS)
		}
	}
}

// ---------------------------------------------------------------------------
// Script shape: markers present, ordered, file deleted on success
// ---------------------------------------------------------------------------

// heartbeatOrder asserts the phase markers appear in execution order in
// the rendered script (textual order matches execution order on the
// happy path; fallback branches only add later text).
func heartbeatOrder(t *testing.T, op, script string, phases []string) {
	t.Helper()
	prev := -1
	for _, p := range phases {
		marker := "Write-Heartbeat '" + p + "'"
		idx := strings.Index(script, marker)
		if idx < 0 {
			t.Errorf("%s script missing phase marker %q", op, marker)
			return
		}
		if idx < prev {
			t.Errorf("%s script: marker %q out of order", op, marker)
			return
		}
		prev = idx
	}
	if !strings.Contains(script, "Remove-Item -Path $HeartbeatFile -Force") {
		t.Errorf("%s script must delete the phase file on success", op)
	}
}

func TestIISHeartbeat_BindingCreate_Shape(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	heartbeatOrder(t, "binding create", gotScript, []string{"header", "get", "mutate", "verify", "envelope"})
	if !strings.Contains(gotScript, "Write-Heartbeat 'save'") {
		t.Error("binding create must carry the save marker (XML fallback path)")
	}
}

func TestIISHeartbeat_BindingDelete_Shape(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if err := c.Delete(context.Background(), "web", "https", "*:443:example.com"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	heartbeatOrder(t, "binding delete", gotScript, []string{"header", "get", "mutate", "verify", "envelope"})
}

func TestIISHeartbeat_BindingUpdate_Shape(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	in := iisBindingCreateInput()
	if _, err := c.Update(context.Background(), in); err != nil {
		t.Fatalf("Update: %v", err)
	}
	heartbeatOrder(t, "binding update", gotScript, []string{"header", "get", "mutate", "save", "verify", "envelope"})
}

func TestIISHeartbeat_SiteCreate_Shape(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisSiteOK(t, testIISSiteState()), "", nil
	})
	defer restore()

	c := iisSiteNewClient(t)
	phys, pool := `C:\inetpub\wwwroot`, "DefaultAppPool"
	if _, err := c.Create(context.Background(), IISSiteInput{Name: "web", Settings: IISSiteSettings{PhysicalPath: &phys, ApplicationPool: &pool}}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	heartbeatOrder(t, "site create", gotScript, []string{"header", "get", "mutate", "verify", "envelope"})
	if strings.Contains(gotScript, "Write-Heartbeat 'save'") {
		t.Error("site create has no direct config Save step and must not forge a save marker")
	}
}

func TestIISHeartbeat_SiteDelete_Shape(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisSiteOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	c := iisSiteNewClient(t)
	if err := c.Delete(context.Background(), "web"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	heartbeatOrder(t, "site delete", gotScript, []string{"header", "get", "mutate", "envelope"})
}

// ---------------------------------------------------------------------------
// Go probe: last_phase attach on EnvelopeStageTimeout ONLY
// ---------------------------------------------------------------------------

func TestIISHeartbeat_BindingTimeout_AttachesLastPhase(t *testing.T) {
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		if strings.Contains(script, "$hbProbePath") {
			return "phase=verify ts=2026-12-12T00:00:00.0000000+00:00\n", "", nil
		}
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	c := iisBindingNewClient(t)
	_, err := c.runBindingEnvelope(context.Background(), "read", "web", "$x = 1")
	var abe *IISBindingError
	if !errors.As(err, &abe) {
		t.Fatalf("expected *IISBindingError, got %T (%v)", err, err)
	}
	if !strings.Contains(abe.Message, `operation "read" timed out or was cancelled`) {
		t.Errorf("original timeout message must be unchanged, got %q", abe.Message)
	}
	if abe.Context["last_phase"] != "verify" {
		t.Errorf("last_phase = %q, want %q (ctx %v)", abe.Context["last_phase"], "verify", abe.Context)
	}
	if abe.Context["phase_ts"] != "2026-12-12T00:00:00.0000000+00:00" {
		t.Errorf("phase_ts missing, ctx %v", abe.Context)
	}
}

func TestIISHeartbeat_SiteTimeout_AttachesLastPhase(t *testing.T) {
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		if strings.Contains(script, "$hbProbePath") {
			return "phase=mutate ts=2026-12-12T00:00:01Z\n", "", nil
		}
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	c := iisSiteNewClient(t)
	_, err := c.runSiteEnvelope(context.Background(), "create", "web", "$x = 1")
	var ase *IISSiteError
	if !errors.As(err, &ase) {
		t.Fatalf("expected *IISSiteError, got %T (%v)", err, err)
	}
	if ase.Context["last_phase"] != "mutate" {
		t.Errorf("last_phase = %q, want %q (ctx %v)", ase.Context["last_phase"], "mutate", ase.Context)
	}
}

func TestIISHeartbeat_ProbeAbsent(t *testing.T) {
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		if strings.Contains(script, "$hbProbePath") {
			return "HEARTBEAT:ABSENT\n", "", nil
		}
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	c := iisBindingNewClient(t)
	_, err := c.runBindingEnvelope(context.Background(), "create", "web", "$x = 1")
	var abe *IISBindingError
	if !errors.As(err, &abe) {
		t.Fatalf("expected *IISBindingError, got %T (%v)", err, err)
	}
	if abe.Context["last_phase"] != "absent" {
		t.Errorf("last_phase = %q, want absent (ctx %v)", abe.Context["last_phase"], abe.Context)
	}
	if _, ok := abe.Context["phase_ts"]; ok {
		t.Errorf("absent must not carry phase_ts (ctx %v)", abe.Context)
	}
}

func TestIISHeartbeat_ProbeError_Unreadable(t *testing.T) {
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		if strings.Contains(script, "$hbProbePath") {
			return "", "", context.DeadlineExceeded
		}
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	c := iisBindingNewClient(t)
	before := `operation "delete" timed out or was cancelled`
	_, err := c.runBindingEnvelope(context.Background(), "delete", "web", "$x = 1")
	var abe *IISBindingError
	if !errors.As(err, &abe) {
		t.Fatalf("expected *IISBindingError, got %T (%v)", err, err)
	}
	if abe.Context["last_phase"] != "unreadable" {
		t.Errorf("last_phase = %q, want unreadable (ctx %v)", abe.Context["last_phase"], abe.Context)
	}
	if !strings.Contains(abe.Message, before) {
		t.Errorf("original error must stay unchanged, got %q", abe.Message)
	}
}

func TestIISHeartbeat_ProbeTimeout_Unreadable(t *testing.T) {
	oldTimeout := iisHeartbeatProbeTimeout
	iisHeartbeatProbeTimeout = 50 * time.Millisecond
	defer func() { iisHeartbeatProbeTimeout = oldTimeout }()

	restore := stubIISRun(func(ctx context.Context, _ *Client, script, _ string) (string, string, error) {
		if strings.Contains(script, "$hbProbePath") {
			<-ctx.Done()
			return "", "", ctx.Err()
		}
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	c := iisBindingNewClient(t)
	_, err := c.runBindingEnvelope(context.Background(), "update", "web", "$x = 1")
	var abe *IISBindingError
	if !errors.As(err, &abe) {
		t.Fatalf("expected *IISBindingError, got %T (%v)", err, err)
	}
	if abe.Context["last_phase"] != "unreadable" {
		t.Errorf("probe timeout must surface unreadable, got %q (ctx %v)", abe.Context["last_phase"], abe.Context)
	}
}

// App-pool heartbeat parity (#615 amplification fix): runAppPoolEnvelope
// and its stdin variant must carry the same prelude/trailer and
// timeout-only probe as site/binding, so app-pool stalls are
// attributable (last_phase) instead of absent.
func TestIISHeartbeat_AppPoolTimeout_AttachesLastPhase(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(c *IISAppPoolClient) error
	}{
		{"envelope", func(c *IISAppPoolClient) error {
			_, err := c.runAppPoolEnvelope(context.Background(), "update", "api", "$x = 1")
			return err
		}},
		{"envelope with input", func(c *IISAppPoolClient) error {
			_, err := c.runAppPoolEnvelopeWithInput(context.Background(), "update", "api", "$x = 1", "s3cret\n")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotScript string
			restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
				if strings.Contains(script, "$hbProbePath") {
					return "phase=header ts=2026-12-12T00:00:02Z\n", "", nil
				}
				gotScript = script
				return "", "", context.DeadlineExceeded
			})
			defer restore()

			c := iis615NewAppPoolClient(t, "winiis-hb-pool")
			err := tc.run(c)
			var ape *IISAppPoolError
			if !errors.As(err, &ape) {
				t.Fatalf("expected *IISAppPoolError, got %T (%v)", err, err)
			}
			if ape.Context["last_phase"] != "header" {
				t.Errorf("last_phase = %q, want header (ctx %v)", ape.Context["last_phase"], ape.Context)
			}
			// Prelude/trailer present and ordered around the user script.
			hbIdx := strings.Index(gotScript, "$HeartbeatFile")
			scriptIdx := strings.Index(gotScript, "$x = 1")
			trailerIdx := strings.Index(gotScript, "Remove-Item -Path $HeartbeatFile")
			if hbIdx < 0 || scriptIdx < 0 || trailerIdx < 0 || !(hbIdx < scriptIdx && scriptIdx < trailerIdx) {
				t.Errorf("app-pool script must order heartbeat prelude < script < trailer (hb=%d script=%d trailer=%d):\n%s", hbIdx, scriptIdx, trailerIdx, gotScript)
			}
		})
	}
}

func TestIISHeartbeat_RemoteErrorCarriesNoLastPhase(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var probeCalls int
	prevProbe := iisHeartbeatProbeRun
	iisHeartbeatProbeRun = func(context.Context, *Client, string) (string, string) {
		probeCalls++
		return "mutate", ""
	}
	defer func() { iisHeartbeatProbeRun = prevProbe }()

	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return iisBindingErr(t, "conflict", "taken"), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	_, err := c.runBindingEnvelope(context.Background(), "create", "web", "$x = 1")
	var abe *IISBindingError
	if !errors.As(err, &abe) {
		t.Fatalf("expected *IISBindingError, got %T (%v)", err, err)
	}
	if probeCalls != 0 {
		t.Errorf("remote (Emit-Err) failures must not trigger the probe, got %d calls", probeCalls)
	}
	if _, ok := abe.Context["last_phase"]; ok {
		t.Errorf("remote failures must not carry last_phase (ctx %v)", abe.Context)
	}
}
