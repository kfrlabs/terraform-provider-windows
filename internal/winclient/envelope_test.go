package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// envelopeRunner returns a runner that serves one canned result and records
// the script/stdin it was called with.
func envelopeRunner(stdout, stderr string, err error, gotScript, gotStdin *string) EnvelopeRunner {
	return func(_ context.Context, script, stdin string) (string, string, error) {
		if gotScript != nil {
			*gotScript = script
		}
		if gotStdin != nil {
			*gotStdin = stdin
		}
		return stdout, stderr, err
	}
}

func TestRunEnvelopeSuccess(t *testing.T) {
	var script, stdin string
	resp, eerr := runEnvelope(context.Background(),
		envelopeRunner(`{"ok":true,"data":{"value":"x"}}`, "", nil, &script, &stdin),
		"read", "Get-Thing", "secret\n", map[string]string{"host": "win01"})

	if eerr != nil {
		t.Fatalf("unexpected error: %v", eerr)
	}
	if resp == nil || !resp.OK {
		t.Fatalf("unexpected envelope: %+v", resp)
	}
	if string(resp.Data) != `{"value":"x"}` {
		t.Errorf("Data = %s", resp.Data)
	}
	if script != "Get-Thing" || stdin != "secret\n" {
		t.Errorf("runner received script=%q stdin=%q", script, stdin)
	}
}

func TestRunEnvelopeTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	base := map[string]string{"host": "win01", "path": `C:\dir`}
	resp, eerr := runEnvelope(ctx,
		envelopeRunner("", "", context.Canceled, nil, nil),
		"read", "Get-Thing", "", base)

	if eerr == nil {
		t.Fatal("expected a timeout error")
	}
	if resp != nil {
		t.Errorf("timeout must not return an envelope, got %+v", resp)
	}
	if eerr.Stage != EnvelopeStageTimeout {
		t.Errorf("Stage = %q, want %q", eerr.Stage, EnvelopeStageTimeout)
	}
	if !errors.Is(eerr, context.Canceled) {
		t.Errorf("Cause should wrap context.Canceled, got %v", eerr)
	}
	if !strings.Contains(eerr.Message, `"read"`) || !strings.Contains(eerr.Message, "timed out or was cancelled") {
		t.Errorf("Message = %q", eerr.Message)
	}
	if eerr.Context["host"] != "win01" || eerr.Context["path"] != `C:\dir` || eerr.Context["operation"] != "read" {
		t.Errorf("Context = %#v", eerr.Context)
	}
	if base["operation"] != "" {
		t.Errorf("base context was mutated: %#v", base)
	}
}

func TestRunEnvelopeTimeoutRemoteOutputLabel(t *testing.T) {
	// F14 (2026-12-12): the timeout context must distinguish "no remote
	// byte" from "partial output then silence" without touching the
	// transport. No retry behaviour changes: stage/message/cause stay.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, eerr := runEnvelope(ctx,
		envelopeRunner("", "", context.Canceled, nil, nil),
		"update", "Set-Thing", "", nil)
	if eerr == nil || eerr.Stage != EnvelopeStageTimeout {
		t.Fatalf("expected a timeout error, got %+v", eerr)
	}
	if eerr.Context["remote_output"] != "none" {
		t.Errorf("remote_output = %q, want %q", eerr.Context["remote_output"], "none")
	}
	if eerr.Context["stdout_bytes"] != "0" || eerr.Context["stderr_bytes"] != "0" {
		t.Errorf("byte counts = %q/%q, want 0/0", eerr.Context["stdout_bytes"], eerr.Context["stderr_bytes"])
	}

	_, eerr = runEnvelope(ctx,
		envelopeRunner("detach-clear:get-done\r\n", "warn", context.Canceled, nil, nil),
		"update", "Set-Thing", "", nil)
	if eerr == nil || eerr.Stage != EnvelopeStageTimeout {
		t.Fatalf("expected a timeout error, got %+v", eerr)
	}
	if eerr.Context["remote_output"] != "partial" {
		t.Errorf("remote_output = %q, want %q", eerr.Context["remote_output"], "partial")
	}
	if eerr.Context["stdout_bytes"] == "0" || eerr.Context["stdout_bytes"] == "" {
		t.Errorf("stdout_bytes = %q, want the surviving byte count", eerr.Context["stdout_bytes"])
	}
	if !strings.Contains(eerr.Message, "timed out or was cancelled") {
		t.Errorf("Message = %q, want the unchanged timeout message", eerr.Message)
	}
}

// F14 (2026-12-12, campagne acc-cycles 2612120347, CYCLE=5): the timeout
// Context must carry transport-level timing (fail-loud, stage/message
// untouched). Timestamps are monotonic: TTFB is >= 0 and never exceeds the
// wait since the request was written.
func TestRunEnvelopeTimeoutTTFBMonotonic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, eerr := runEnvelope(ctx,
		func(ctx context.Context, script, stdin string) (string, string, error) {
			p := probeFromContext(ctx)
			if p == nil {
				t.Error("expected a timing probe in the runner context")
				return "", "", context.Canceled
			}
			p.markRequestWritten("oneshot")
			time.Sleep(10 * time.Millisecond)
			p.markBytes(128)
			return "partial-line", "", context.Canceled
		},
		"update", "Set-Thing", "", nil)
	if eerr == nil || eerr.Stage != EnvelopeStageTimeout {
		t.Fatalf("expected a timeout error, got %+v", eerr)
	}
	ttfb, err := strconv.ParseInt(eerr.Context["time_to_first_byte_ms"], 10, 64)
	if err != nil {
		t.Fatalf("time_to_first_byte_ms = %q, want a numeric TTFB: %v", eerr.Context["time_to_first_byte_ms"], err)
	}
	if ttfb < 0 || ttfb > 60_000 {
		t.Errorf("time_to_first_byte_ms = %d, want a monotonic 0..elapsed value", ttfb)
	}
	if eerr.Context["bytes_before_stall"] != "128" {
		t.Errorf("bytes_before_stall = %q, want %q", eerr.Context["bytes_before_stall"], "128")
	}
	if eerr.Context["remote_output"] != "partial" {
		t.Errorf("remote_output = %q, want %q", eerr.Context["remote_output"], "partial")
	}
}

// F14 (2026-12-12, campagne acc-cycles 2612120347, CYCLE=5): contrast the
// two stall signatures -- "none" with a grand TTFB (pre-execution stall:
// the one-shot transport waited ~599s without a byte, surviving output
// empty) vs "partial" with a small TTFB and bytes (script started, then
// silence mid-run). The grand TTFB must exceed the small one.
func TestRunEnvelopeTimeoutTTFBNoneVsPartial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// none + grand TTFB: one-shot, request written ~599123ms ago, no byte.
	_, noneErr := runEnvelope(ctx,
		func(ctx context.Context, script, stdin string) (string, string, error) {
			p := probeFromContext(ctx)
			p.markRequestWritten("oneshot")
			p.mu.Lock()
			p.writeTime = time.Now().Add(-599123 * time.Millisecond)
			p.mu.Unlock()
			return "", "", context.Canceled
		},
		"create", "New-Thing", "", nil)
	if noneErr == nil || noneErr.Stage != EnvelopeStageTimeout {
		t.Fatalf("expected a timeout error, got %+v", noneErr)
	}
	if noneErr.Context["remote_output"] != "none" {
		t.Errorf("remote_output = %q, want %q", noneErr.Context["remote_output"], "none")
	}
	grand, err := strconv.ParseInt(noneErr.Context["time_to_first_byte_ms"], 10, 64)
	if err != nil {
		t.Fatalf("none time_to_first_byte_ms = %q, want numeric elapsed: %v", noneErr.Context["time_to_first_byte_ms"], err)
	}
	if grand < 599000 {
		t.Errorf("none TTFB = %d, want >= 599000 (grand pre-execution wait)", grand)
	}
	if noneErr.Context["bytes_before_stall"] != "0" {
		t.Errorf("none bytes_before_stall = %q, want %q", noneErr.Context["bytes_before_stall"], "0")
	}

	// partial + small TTFB: one-shot, first byte 812ms after write, 4096
	// bytes observed before the silence.
	_, partialErr := runEnvelope(ctx,
		func(ctx context.Context, script, stdin string) (string, string, error) {
			p := probeFromContext(ctx)
			p.markRequestWritten("oneshot")
			p.markBytes(4096)
			p.mu.Lock()
			p.firstTime = p.writeTime.Add(812 * time.Millisecond)
			p.mu.Unlock()
			return strings.Repeat("x", 4096), "", context.Canceled
		},
		"create", "New-Thing", "", nil)
	if partialErr == nil || partialErr.Stage != EnvelopeStageTimeout {
		t.Fatalf("expected a timeout error, got %+v", partialErr)
	}
	if partialErr.Context["remote_output"] != "partial" {
		t.Errorf("remote_output = %q, want %q", partialErr.Context["remote_output"], "partial")
	}
	if partialErr.Context["time_to_first_byte_ms"] != "812" {
		t.Errorf("partial time_to_first_byte_ms = %q, want %q", partialErr.Context["time_to_first_byte_ms"], "812")
	}
	if partialErr.Context["bytes_before_stall"] != "4096" {
		t.Errorf("partial bytes_before_stall = %q, want %q", partialErr.Context["bytes_before_stall"], "4096")
	}
	small, err := strconv.ParseInt(partialErr.Context["time_to_first_byte_ms"], 10, 64)
	if err != nil {
		t.Fatalf("partial TTFB not numeric: %v", err)
	}
	if grand <= small {
		t.Errorf("contrast broken: none TTFB %d <= partial TTFB %d", grand, small)
	}
}

// F14 (2026-12-12, campagne acc-cycles 2612120347, CYCLE=5): the REPL
// honestly reports unknown when its line-observed output was abandoned on
// Close -- never an invented elapsed value (reviewer reserve, cycle 4).
func TestRunEnvelopeTimeoutTTFBUnknownRepl(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, eerr := runEnvelope(ctx,
		func(ctx context.Context, script, stdin string) (string, string, error) {
			p := probeFromContext(ctx)
			p.markRequestWritten("repl")
			// No markBytes: the response lines were discarded on cancel.
			return "", "", context.Canceled
		},
		"create", "New-Thing", "", nil)
	if eerr == nil || eerr.Stage != EnvelopeStageTimeout {
		t.Fatalf("expected a timeout error, got %+v", eerr)
	}
	if eerr.Context["time_to_first_byte_ms"] != "unknown (repl-discard)" {
		t.Errorf("time_to_first_byte_ms = %q, want %q", eerr.Context["time_to_first_byte_ms"], "unknown (repl-discard)")
	}
	if eerr.Context["bytes_before_stall"] != "0" {
		t.Errorf("bytes_before_stall = %q, want %q", eerr.Context["bytes_before_stall"], "0")
	}
	if eerr.Context["remote_output"] != "none" {
		t.Errorf("remote_output = %q, want %q", eerr.Context["remote_output"], "none")
	}
	if !strings.Contains(eerr.Message, "timed out or was cancelled") {
		t.Errorf("Message = %q, want the unchanged timeout message", eerr.Message)
	}
}

func TestRunEnvelopeTransportError(t *testing.T) {
	transportErr := errors.New("ssh dial failed")
	resp, eerr := runEnvelope(context.Background(),
		envelopeRunner("partial-out", "partial-err", transportErr, nil, nil),
		"create", "New-Thing", "", map[string]string{"host": "win01"})

	if eerr == nil {
		t.Fatal("expected a transport error")
	}
	if resp != nil {
		t.Errorf("transport failure must not return an envelope, got %+v", resp)
	}
	if eerr.Stage != EnvelopeStageTransport {
		t.Errorf("Stage = %q, want %q", eerr.Stage, EnvelopeStageTransport)
	}
	if !errors.Is(eerr, transportErr) {
		t.Errorf("Cause should wrap the transport error, got %v", eerr)
	}
	if eerr.Context["operation"] != "create" || eerr.Context["stdout"] != "partial-out" || eerr.Context["stderr"] != "partial-err" {
		t.Errorf("Context = %#v", eerr.Context)
	}
}

func TestRunEnvelopeNoEnvelope(t *testing.T) {
	resp, eerr := runEnvelope(context.Background(),
		envelopeRunner("not json at all", "warn", nil, nil, nil),
		"delete", "Remove-Thing", "", map[string]string{"host": "win01"})

	if eerr == nil {
		t.Fatal("expected a missing-envelope error")
	}
	if resp != nil {
		t.Errorf("missing envelope must not return an envelope, got %+v", resp)
	}
	if eerr.Stage != EnvelopeStageNoEnvelope {
		t.Errorf("Stage = %q, want %q", eerr.Stage, EnvelopeStageNoEnvelope)
	}
	if !strings.Contains(eerr.Message, "no JSON envelope returned") {
		t.Errorf("Message = %q", eerr.Message)
	}
	if eerr.Context["stdout"] != "not json at all" || eerr.Context["stderr"] != "warn" {
		t.Errorf("Context = %#v", eerr.Context)
	}
}

func TestRunEnvelopeInvalidJSON(t *testing.T) {
	resp, eerr := runEnvelope(context.Background(),
		envelopeRunner("{not valid json}", "", nil, nil, nil),
		"update", "Set-Thing", "", map[string]string{"host": "win01"})

	if eerr == nil {
		t.Fatal("expected an invalid-JSON error")
	}
	if resp != nil {
		t.Errorf("invalid JSON must not return an envelope, got %+v", resp)
	}
	if eerr.Stage != EnvelopeStageInvalidJSON {
		t.Errorf("Stage = %q, want %q", eerr.Stage, EnvelopeStageInvalidJSON)
	}
	var syntaxErr *json.SyntaxError
	if !errors.As(eerr, &syntaxErr) {
		t.Errorf("Cause should wrap the JSON syntax error, got %v", eerr)
	}
	if !strings.Contains(eerr.Message, "invalid JSON envelope") {
		t.Errorf("Message = %q", eerr.Message)
	}
	if eerr.Context["stdout"] != "{not valid json}" {
		t.Errorf("Context = %#v", eerr.Context)
	}
}

func TestRunEnvelopeRemoteError(t *testing.T) {
	resp, eerr := runEnvelope(context.Background(),
		envelopeRunner(`{"ok":false,"kind":"not_found","message":"dir is gone","context":{"path":"script-path","detail":"d"}}`, "", nil, nil, nil),
		"read", "Get-Thing", "", map[string]string{"host": "win01", "path": `C:\dir`})

	if eerr == nil {
		t.Fatal("expected a remote error")
	}
	if resp == nil || resp.OK {
		t.Fatalf("remote error should still return the envelope, got %+v", resp)
	}
	if eerr.Stage != EnvelopeStageRemote {
		t.Errorf("Stage = %q, want %q", eerr.Stage, EnvelopeStageRemote)
	}
	if eerr.RemoteKind != "not_found" || eerr.Message != "dir is gone" {
		t.Errorf("kind/message = %q/%q", eerr.RemoteKind, eerr.Message)
	}
	// Client-supplied identity must override a script-provided value, and
	// unrelated script context must survive.
	if eerr.Context["path"] != `C:\dir` {
		t.Errorf("path = %q, want the client-supplied value", eerr.Context["path"])
	}
	if eerr.Context["detail"] != "d" || eerr.Context["host"] != "win01" || eerr.Context["operation"] != "read" {
		t.Errorf("Context = %#v", eerr.Context)
	}
	if eerr.Cause != nil {
		t.Errorf("remote rejection has no Go cause, got %v", eerr.Cause)
	}
}

func TestRunEnvelopeNilRunner(t *testing.T) {
	_, eerr := runEnvelope(context.Background(), nil, "read", "Get-Thing", "", nil)
	if eerr == nil {
		t.Fatal("expected an error for a nil runner")
	}
	if eerr.Stage != EnvelopeStageTransport {
		t.Errorf("Stage = %q, want %q", eerr.Stage, EnvelopeStageTransport)
	}
	if eerr.Context["operation"] != "read" {
		t.Errorf("Context = %#v", eerr.Context)
	}
}

func TestTruncateBacksOffToARuneBoundary(t *testing.T) {
	// French and Chinese text: 1-, 2- and 3-byte runes, so most cut offsets land inside one
	s := strings.Repeat("Accès refusé — 失败 ", 64)
	for maxLen := 0; maxLen <= len(s); maxLen++ {
		got := truncate(s, maxLen)
		if !utf8.ValidString(got) {
			t.Fatalf("truncate(%q, %d) is not valid UTF-8: %q", s[:32], maxLen, got)
		}
		body := strings.TrimSuffix(got, "...[truncated]")
		if !strings.HasPrefix(s, body) {
			t.Fatalf("truncate(s, %d) dropped or changed bytes: %q", maxLen, body)
		}
		if maxLen < len(s) && len(body) > maxLen {
			t.Fatalf("truncate(s, %d) kept %d bytes", maxLen, len(body))
		}
	}
	// a 2-byte rune cut after its first byte has nothing whole to keep
	if got := truncate("é", 1); got != "...[truncated]" {
		t.Fatalf("truncate(\"é\", 1) = %q, want just the marker", got)
	}
	// a 4-byte rune cut inside keeps only the whole prefix (worst-case back-off of 3)
	if got := truncate("a💥b", 2); got != "a...[truncated]" {
		t.Fatalf("truncate(\"a💥b\", 2) = %q, want %q", got, "a...[truncated]")
	}
	if got := truncate("a💥b", 5); got != "a💥...[truncated]" {
		t.Fatalf("truncate(\"a💥b\", 5) = %q, want %q", got, "a💥...[truncated]")
	}
	if got := truncate("ok", 5); got != "ok" {
		t.Fatalf("truncate(\"ok\", 5) = %q, want the string unchanged", got)
	}
}
