package winclient

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// decodePowerShell reverses encodePowerShell: base64 -> UTF-16LE -> string.
// It mirrors what the REPL bootstrap does on the remote host.
func decodePowerShell(t *testing.T, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("UTF-16LE payload has odd length %d", len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &u16); err != nil {
		t.Fatalf("utf16 read: %v", err)
	}
	return string(utf16.Decode(u16))
}

func TestEncodePowerShellRoundTrip(t *testing.T) {
	for _, script := range []string{
		"",
		"Get-Service",
		"Write-Output 'héllo € ✓'", // non-ASCII must survive UTF-16LE
	} {
		if got := decodePowerShell(t, encodePowerShell(script)); got != script {
			t.Errorf("round-trip mismatch: got %q want %q", got, script)
		}
	}
}

// assignmentLine returns the trimmed first line of script that assigns to
// target (the first line containing "target ="), together with its offset in
// script so callers can assert on ordering.
func assignmentLine(script, target string) (line string, offset int, ok bool) {
	off := 0
	for _, l := range strings.Split(script, "\n") {
		if trimmed := strings.TrimSpace(l); strings.Contains(trimmed, target+" =") {
			return trimmed, off, true
		}
		off += len(l) + 1
	}
	return "", 0, false
}

// TestBootstrapsForceUTF8OutputEncoding is the regression guard for #102: both
// bootstraps must force the console encoding to UTF-8 before anything is read
// or written.
//
// Every response byte reaches Go through [Console]::Out.WriteLine, whose
// encoding is [Console]::OutputEncoding — the OEM/ANSI code page on
// powershell.exe 5.1 with a redirected stdout, not UTF-8. Non-ASCII
// characters (a windows_service or windows_local_group description) were lost
// there, and encoding/json then had nothing left to decode.
//
// The corruption happens inside Windows, on the remote host, so no pure-Go test
// can reproduce it: the fake SSH server in sshtest_test.go serves canned
// responses and never executes PowerShell, and TestEncodePowerShellRoundTrip
// only round-trips encodePowerShell in-process without touching a transport.
// Asserting on the bootstrap source is therefore the strongest guard this
// side can offer — it is what makes the fix impossible to delete by accident.
func TestBootstrapsForceUTF8OutputEncoding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string
		// before is a substring that must still appear AFTER the encoding
		// assignments: [Console]::Out caches a writer built from the encoding
		// in force when it is first used, and on the one-shot transport the
		// stdin reader must not be read before the encoding is settled either.
		before string
	}{
		{"oneShotBootstrap", oneShotBootstrap, "$ln=[Console]::In.ReadLine()"},
		{"psReplBootstrap", psReplBootstrap, "[Console]::Out.WriteLine('" + replReadyPrefix + "'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The encoder must be BOM-less: New-Object Text.UTF8Encoding
			// $false. The [Text.Encoding]::UTF8 static property emits a BOM
			// on redirected stdout, which would prefix the first JSON /
			// handshake line and break prefix matching.
			if !strings.Contains(tc.script, "New-Object Text.UTF8Encoding $false") {
				t.Errorf("%s never constructs the BOM-less UTF-8 encoder (New-Object Text.UTF8Encoding $false)", tc.name)
			}
			// [Console]::OutputEncoding governs how PowerShell encodes what it
			// writes to the console (and how it decodes native exes' stdout);
			// $OutputEncoding governs pipe-to-native input. Both matter.
			lastAssignment := -1
			for _, target := range []string{"[Console]::OutputEncoding", "$OutputEncoding"} {
				line, offset, ok := assignmentLine(tc.script, target)
				if !ok {
					t.Errorf("%s never assigns %s", tc.name, target)
					continue
				}
				if !strings.Contains(line, "$__wcUtf8NoBom") {
					t.Errorf("%s assigns %s to %q, want the BOM-less $__wcUtf8NoBom encoder", tc.name, target, line)
				}
				if strings.Contains(line, "[Text.Encoding]::UTF8") {
					t.Errorf("%s assigns %s via BOM-emitting [Text.Encoding]::UTF8: %q", tc.name, target, line)
				}
				// The assignment must stay guarded: $ErrorActionPreference is
				// 'Stop' on the very first line of both bootstraps, so an
				// unguarded assignment that throws on some host (no console
				// attached, restricted language mode) would break EVERY call
				// there instead of degrading to the previous behaviour.
				if !strings.HasPrefix(line, "try {") || !strings.Contains(line, "} catch {") {
					t.Errorf("%s assigns %s outside a try/catch guard: %q", tc.name, target, line)
				}
				lastAssignment = max(lastAssignment, offset)
			}
			idx := strings.Index(tc.script, tc.before)
			if idx < 0 {
				t.Fatalf("%s no longer contains %q", tc.name, tc.before)
			}
			if lastAssignment > idx {
				t.Errorf("%s sets the encoding after %q, so the first write keeps the old code page", tc.name, tc.before)
			}
		})
	}
}

// TestOneShotBootstrapForcesUTF8InputEncoding is the regression guard for
// the F01 acceptance bug (campaign test/acc-cycles-dsc_resource): the
// one-shot powershell.exe 5.1 bootstrap decoded its stdin remainder with the
// OEM code page (ibm850), so every multi-byte UTF-8 sequence in the DSC
// properties/credentials JSON arrived as mojibake (U+00E8 -> U+251C U+00BF)
// while the pure-ASCII JSON framing survived, and Invoke-DscResource silently
// wrote the corrupted value.
//
// Go writes the stdin payload as raw UTF-8 bytes (composeOneShotStdin), so
// the remote side must decode it as UTF-8: [Console]::InputEncoding is pinned
// to the BOM-less encoder before the first [Console]::In read, mirroring the
// #102 OutputEncoding fix. The script line is base64 (pure ASCII), so UTF-8
// decoding is identity for it.
//
// The corruption happens inside Windows, on the remote host, so no pure-Go
// test can reproduce it (see TestBootstrapsForceUTF8OutputEncoding):
// asserting on the bootstrap source is the strongest guard this side offers.
func TestOneShotBootstrapForcesUTF8InputEncoding(t *testing.T) {
	line, _, ok := assignmentLine(oneShotBootstrap, "[Console]::InputEncoding")
	if !ok {
		t.Fatal("oneShotBootstrap never assigns [Console]::InputEncoding: non-ASCII stdin is decoded with the OEM code page (F01)")
	}
	if !strings.Contains(line, "$__wcUtf8NoBom") {
		t.Errorf("oneShotBootstrap assigns [Console]::InputEncoding to %q, want the BOM-less $__wcUtf8NoBom encoder", line)
	}
	if strings.Contains(line, "[Text.Encoding]::UTF8") {
		t.Errorf("oneShotBootstrap assigns [Console]::InputEncoding via BOM-emitting [Text.Encoding]::UTF8: %q", line)
	}
	if !strings.HasPrefix(line, "try {") || !strings.Contains(line, "} catch {") {
		t.Errorf("oneShotBootstrap assigns [Console]::InputEncoding outside a try/catch guard: %q", line)
	}
	// The pin must precede the first stdin read: [Console]::In decodes with
	// the encoding in force when it is first touched.
	firstRead := strings.Index(oneShotBootstrap, "[Console]::In.ReadLine()")
	if firstRead < 0 {
		t.Fatal("oneShotBootstrap no longer reads its script via [Console]::In.ReadLine()")
	}
	if strings.Index(oneShotBootstrap, "[Console]::InputEncoding") > firstRead {
		t.Error("oneShotBootstrap pins [Console]::InputEncoding after the first stdin read, so the first read keeps the OEM code page")
	}
	// The rebound secret stream must decode explicitly as UTF-8 as well,
	// rather than relying on the StreamReader default. PowerShell 5.1
	// throws deterministically when the MemoryStream construction is
	// nested inside the two-argument StreamReader call, so the bootstrap
	// creates the stream first and rebinds it in a separate statement.
	if strings.Contains(oneShotBootstrap, "New-Object IO.StreamReader(New-Object IO.MemoryStream") {
		t.Error("oneShotBootstrap nests the MemoryStream construction inside the two-argument StreamReader call, which throws on PowerShell 5.1")
	}
	if !strings.Contains(oneShotBootstrap, "New-Object IO.MemoryStream(,$__wcSecretBytes)") {
		t.Error("oneShotBootstrap no longer buffers the secret remainder in a separate MemoryStream statement")
	}
	if !strings.Contains(oneShotBootstrap, "New-Object IO.StreamReader($__wcSecretStream,$__wcUtf8NoBom)") {
		t.Error("oneShotBootstrap rebinds the secret stream without the explicit UTF-8 decoder in a separate StreamReader statement")
	}
}

// TestOneShotBootstrapEOFBeforeTerminatorThrows is the source-level pin
// for the F06 attempt-3 framing guard (issue #615, lab triage run
// 2701012237 F12): both one-shot bootstraps accumulate short ReadLine
// lines until the empty-line terminator, and a null ReadLine (EOF before
// the terminator) must throw — never fall through to decode/execute a
// truncated script. The corruption/stall this guards happens inside
// Windows, so no pure-Go test can execute the bootstrap; asserting the
// guard's presence and ordering relative to the decode is the strongest
// guard this side offers (the Go-level framing simulation pin lives in
// TestComposeOneShotStdinFramingRoundTrip, transport_test.go).
func TestOneShotBootstrapEOFBeforeTerminatorThrows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string
	}{
		{"oneShotBootstrap", oneShotBootstrap},
		{"oneShotBootstrapWithMarkers", oneShotBootstrapWithMarkers("os-abc123-1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readLine := strings.Index(tc.script, "$ln=[Console]::In.ReadLine()")
			throw := strings.Index(tc.script, "if ($null -eq $ln) { throw 'winclient one-shot bootstrap: EOF before base64 terminator' }")
			breakAt := strings.Index(tc.script, "if ($ln -eq '') { break }")
			accum := strings.Index(tc.script, "$b64+=$ln")
			decode := strings.Index(tc.script, "[Convert]::FromBase64String($b64)")
			for _, anchor := range []struct {
				name string
				idx  int
			}{{"ReadLine", readLine}, {"EOF throw", throw}, {"empty-line break", breakAt}, {"accumulate", accum}, {"decode", decode}} {
				if anchor.idx < 0 {
					t.Fatalf("%s missing %s anchor in:\n%s", tc.name, anchor.name, tc.script)
				}
			}
			if readLine >= throw || throw >= breakAt || breakAt >= accum || accum >= decode {
				t.Errorf("%s framing order = readline:%d throw:%d break:%d accum:%d decode:%d, want strictly increasing (EOF must throw before any decode/execute)", tc.name, readLine, throw, breakAt, accum, decode)
			}
			// The pre-attempt-3 single-line form must not creep back:
			// a lone $b64=...ReadLine() assignment is the stalling shape.
			if strings.Contains(tc.script, "$b64=[Console]::In.ReadLine()") {
				t.Errorf("%s regained the single-line $b64=[Console]::In.ReadLine() form (the F12 stall locus)", tc.name)
			}
		})
	}
	// Marker variant: 'after-readline' now means terminator consumed /
	// full script accumulated, so it must sit after the accumulation.
	marker := oneShotBootstrapWithMarkers("os-abc123-1")
	accum := strings.Index(marker, "$b64+=$ln")
	after := strings.Index(marker, "Write-BootstrapMarker 'after-readline'")
	if after < 0 || after < accum {
		t.Errorf("marker 'after-readline' (idx %d) must follow the framing accumulation (idx %d)", after, accum)
	}
}

// TestOneShotBootstrapEOFSentinelShape is the source-shape pin for the
// F13 delivery-confirmation sentinel and the after-decode marker phase
// (#615 resume attempt 1; F13 options 1+2 attribution/diagnostic step).
// As with TestOneShotBootstrapEOFBeforeTerminatorThrows, the real
// bootstrap runs only inside Windows powershell.exe, so no pure-Go test
// can execute it on the lab shapes: asserting the sentinel's emission
// point, stream and uniqueness, and the after-decode phase ordering, is
// the strongest guard this side offers (parse validity of the new
// bootstrap bytes is covered by the psparse corpus entries for both
// bootstraps; the lab ladder is the validator for real surfacing).
//
// Pinned contract:
//   - BOTH bootstraps emit exactly one oneShotEOFSentinel line, via
//     [Console]::Error.WriteLine (stderr channel — never stdout, where
//     the JSON envelope lives), immediately followed by
//     [Console]::Error.Flush() inside the same try block (before its
//     catch), try/catch-guarded, strictly after ReadToEnd and strictly
//     before ScriptBlock::Create. The flush — mirroring the persistent
//     REPL bootstrap's post-marker flushes (session.go) — forces the
//     sentinel onto the wire mid-process, so it surfaces even if the
//     process then hangs after ReadToEnd (the attribution case).
//   - The marker variant (only) writes 'after-decode' after the
//     FromBase64String decode and before ReadToEnd, so a husk parked at
//     after-decode formally localises the stall to ReadToEnd, never to
//     decode. The const bootstrap carries no marker writes at all.
func TestOneShotBootstrapEOFSentinelShape(t *testing.T) {
	// Common prefix of both variants' guarded sentinel statements (the
	// [Console]::Error.Flush() follows the WriteLine inside the same try;
	// the const bootstrap spells the empty catch `{ }`, the marker variant
	// `{}` — each matching its sibling lines).
	sentinelLine := "try { [Console]::Error.WriteLine('" + oneShotEOFSentinel + "')"
	bootstraps := []struct {
		name   string
		script string
	}{
		{"oneShotBootstrap", oneShotBootstrap},
		{"oneShotBootstrapWithMarkers", oneShotBootstrapWithMarkers("os-abc123-1")},
	}
	for _, tc := range bootstraps {
		t.Run(tc.name, func(t *testing.T) {
			readToEnd := strings.Index(tc.script, "$__wcSecret=[Console]::In.ReadToEnd()")
			sentinel := strings.Index(tc.script, sentinelLine)
			create := strings.Index(tc.script, "[ScriptBlock]::Create($code)")
			for _, anchor := range []struct {
				name string
				idx  int
			}{{"ReadToEnd", readToEnd}, {"EOF sentinel line", sentinel}, {"ScriptBlock::Create", create}} {
				if anchor.idx < 0 {
					t.Fatalf("%s missing %s anchor in:\n%s", tc.name, anchor.name, tc.script)
				}
			}
			if readToEnd >= sentinel || sentinel >= create {
				t.Errorf("%s sentinel must sit after ReadToEnd (%d) and before ScriptBlock::Create (%d), got sentinel idx %d", tc.name, readToEnd, sentinel, create)
			}
			if n := strings.Count(tc.script, oneShotEOFSentinel); n != 1 {
				t.Errorf("%s emits the EOF sentinel %d times, want exactly 1", tc.name, n)
			}
			if strings.Contains(tc.script, "[Console]::Out.WriteLine('"+oneShotEOFSentinel) {
				t.Errorf("%s writes the EOF sentinel to stdout ([Console]::Out), where it would pollute the JSON envelope; want [Console]::Error (stderr)", tc.name)
			}
			// Flush pin: [Console]::Error.Flush() must follow the sentinel
			// WriteLine inside the same try block (no catch intervening),
			// mirroring the REPL bootstrap's post-marker flushes
			// (session.go) — otherwise the sentinel can stay buffered
			// while the process hangs after ReadToEnd, defeating the
			// attribution it exists for.
			writeCall := "[Console]::Error.WriteLine('" + oneShotEOFSentinel + "')"
			flushCall := "[Console]::Error.Flush()"
			writeIdx := strings.Index(tc.script, writeCall)
			flushIdx := -1
			tryIdx := -1
			catchIdx := -1
			if writeIdx >= 0 {
				tryIdx = strings.LastIndex(tc.script[:writeIdx], "try {")
				if rel := strings.Index(tc.script[writeIdx:], flushCall); rel >= 0 {
					flushIdx = writeIdx + rel
				}
			}
			if flushIdx >= 0 {
				if rel := strings.Index(tc.script[flushIdx:], "} catch"); rel >= 0 {
					catchIdx = flushIdx + rel
				}
			}
			if writeIdx < 0 || flushIdx < 0 || tryIdx < 0 || catchIdx < 0 {
				t.Errorf("%s sentinel flush shape incomplete (write=%d flush=%d try=%d catch=%d), want [Console]::Error.Flush() after the sentinel WriteLine inside its try:\n%s", tc.name, writeIdx, flushIdx, tryIdx, catchIdx, tc.script)
			} else if tryIdx >= writeIdx || writeIdx >= flushIdx || flushIdx >= catchIdx || strings.Contains(tc.script[writeIdx:flushIdx], "} catch") {
				t.Errorf("%s sentinel flush must sit after the WriteLine (%d) and before the try's catch (%d), inside the same try (try=%d flush=%d):\n%s", tc.name, writeIdx, catchIdx, tryIdx, flushIdx, tc.script)
			}
			if n := strings.Count(tc.script, flushCall); n != 1 {
				t.Errorf("%s flushes stderr %d times, want exactly 1 (the sentinel flush)", tc.name, n)
			}
		})
	}

	// Marker-only after-decode phase, in full protocol order.
	marker := oneShotBootstrapWithMarkers("os-abc123-1")
	anchors := []struct {
		name string
		idx  int
	}{
		{"decode", strings.Index(marker, "[Convert]::FromBase64String($b64)")},
		{"after-decode marker", strings.Index(marker, "try { Write-BootstrapMarker 'after-decode' } catch {}")},
		{"ReadToEnd", strings.Index(marker, "$__wcSecret=[Console]::In.ReadToEnd()")},
	}
	for _, a := range anchors {
		if a.idx < 0 {
			t.Fatalf("marker bootstrap missing %s anchor in:\n%s", a.name, marker)
		}
	}
	if anchors[0].idx >= anchors[1].idx || anchors[1].idx >= anchors[2].idx {
		t.Errorf("after-decode must sit between decode (%d) and ReadToEnd (%d), got idx %d", anchors[0].idx, anchors[2].idx, anchors[1].idx)
	}
	phases := []string{"'entry'", "'after-readline'", "'after-decode'", "'after-readtoend'", "'before-create'", "'after-create'"}
	prev := -1
	for _, p := range phases {
		idx := strings.Index(marker, "Write-BootstrapMarker "+p)
		if idx < 0 {
			t.Fatalf("marker bootstrap missing phase %s in:\n%s", p, marker)
		}
		if idx <= prev {
			t.Errorf("phase %s out of order (idx %d <= prev %d) in:\n%s", p, idx, prev, marker)
		}
		prev = idx
	}
	if strings.Contains(oneShotBootstrap, "after-decode") || strings.Contains(oneShotBootstrap, "Write-BootstrapMarker") {
		t.Errorf("const bootstrap must stay marker-free (after-decode is diagnostic-variant only):\n%s", oneShotBootstrap)
	}
}

// TestOneShotEOFToken pins the abort/delivery attribution token text
// (F13 attempt 1): the sentinel anywhere in captured stderr classifies
// eof-confirmed; its absence — including empty stderr, the F13
// pre-sentinel park — classifies eof-unconfirmed. The literals here pin
// the surfaced error text (corpus/README greps match it), independent of
// the const values the helper returns.
func TestOneShotEOFToken(t *testing.T) {
	// Pin the wire sentinel literal itself, independent of the const:
	// TestOneShotBootstrapEOFSentinelShape pins const<->bootstrap drift,
	// but a joint rename of the const and both bootstrap literals would
	// stay internally consistent while silently changing the fixed
	// token the lab harness greps for on the stderr channel.
	if oneShotEOFSentinel != "tfwinclient-eof-confirmed" {
		t.Errorf("oneShotEOFSentinel = %q, want the fixed wire literal %q", oneShotEOFSentinel, "tfwinclient-eof-confirmed")
	}
	cases := []struct {
		name   string
		stderr string
		want   string
	}{
		{"empty stderr", "", "eof-unconfirmed"},
		{"clixml prologue only", "#< CLIXML\r\n", "eof-unconfirmed"},
		{"sentinel line", oneShotEOFSentinel + "\n", "eof-confirmed"},
		{"sentinel among warnings", "warn one\r\n" + oneShotEOFSentinel + "\r\nwarn two\n", "eof-confirmed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := oneShotEOFToken(tc.stderr); got != tc.want {
				t.Errorf("oneShotEOFToken(%q) = %q, want %q", tc.stderr, got, tc.want)
			}
		})
	}
}

// TestOneShotStreamLatchesSentinelSplitAcrossChunks pins the F14
// streaming latch at unit tier (synthetic chunks through the latch
// writer/scanner directly — honest tier label: this proves the
// scanner, not wire surfacing, which the sshtest tier and the lab
// ladder prove): the sentinel token split across chunk boundaries —
// including byte-at-a-time — must latch; a near-miss diverted by one
// byte must not latch until the real token arrives; and the latch
// must be readable on the grace-expiry pattern (buffers never read).
func TestOneShotStreamLatchesSentinelSplitAcrossChunks(t *testing.T) {
	// Byte-at-a-time: every possible split point is exercised.
	l := newOneShotStreamLatches()
	for i := 0; i < len(oneShotEOFSentinel); i++ {
		l.noteStderr([]byte{oneShotEOFSentinel[i]})
		if i < len(oneShotEOFSentinel)-1 && l.sentinelSeen() {
			t.Fatalf("sentinel latched early after %d of %d bytes", i+1, len(oneShotEOFSentinel))
		}
	}
	if !l.sentinelSeen() {
		t.Fatal("sentinel split byte-at-a-time across chunks did not latch")
	}

	// Split mid-token across two writes, embedded in other stderr.
	l2 := newOneShotStreamLatches()
	l2.noteStderr([]byte("#< CLIXML\r\nwarn tfwinclient-eof-"))
	if l2.sentinelSeen() {
		t.Fatal("half-token must not latch")
	}
	l2.noteStderr([]byte("confirmed\r\nmore warnings\n"))
	if !l2.sentinelSeen() {
		t.Fatal("token straddling the chunk boundary did not latch")
	}

	// Near miss: token prefix diverted by one byte, then the real
	// token in a later chunk still latches.
	l3 := newOneShotStreamLatches()
	l3.noteStderr([]byte("tfwinclient-eof-confirmeX"))
	if l3.sentinelSeen() {
		t.Fatal("diverted near-miss token must not latch")
	}
	l3.noteStderr([]byte(oneShotEOFSentinel + "\n"))
	if !l3.sentinelSeen() {
		t.Fatal("real token after a near miss did not latch")
	}

	// Grace-expiry pattern (F14): bytes arrive through the latch
	// writer wrapping the capped buffer, the buffer is NEVER read
	// (the grace path deliberately leaves it unread), and the token
	// must still derive eof-confirmed from the latch alone.
	var buf cappedTailBuffer
	l4 := newOneShotStreamLatches()
	w := &latchWriter{next: &buf, latches: l4, stderrStream: true}
	if _, err := w.Write([]byte("prologue tfwinclient-eof-")); err != nil {
		t.Fatalf("latch writer: %v", err)
	}
	if _, err := w.Write([]byte("confirmed\n")); err != nil {
		t.Fatalf("latch writer: %v", err)
	}
	if got := l4.token("", false); got != oneShotEOFConfirmed {
		t.Errorf("grace-path token (buffers unread) = %q, want %q from the latch", got, oneShotEOFConfirmed)
	}
	// Latch wins over the readable-buffer scan, and the scan remains
	// the fallback only on buffer-stable paths.
	if got := l4.token("", false); got != oneShotEOFConfirmed {
		t.Errorf("latch token = %q, want %q", got, oneShotEOFConfirmed)
	}
	l5 := newOneShotStreamLatches()
	if got := l5.token(oneShotEOFSentinel, true); got != oneShotEOFConfirmed {
		t.Errorf("buffer-stable scan fallback token = %q, want %q", got, oneShotEOFConfirmed)
	}
	if got := l5.token(oneShotEOFSentinel, false); got != oneShotEOFUnconfirmed {
		t.Errorf("unreadable-buffers token without latch = %q, want %q (scan must not run)", got, oneShotEOFUnconfirmed)
	}

	// Stdout latch: empty writes prove nothing, any byte latches.
	l6 := newOneShotStreamLatches()
	l6.noteStdout(nil)
	l6.noteStdout([]byte{})
	if l6.stdoutSeen() {
		t.Fatal("empty stdout writes must not latch stdoutSeen")
	}
	l6.noteStdout([]byte{0})
	if !l6.stdoutSeen() {
		t.Fatal("a single stdout byte must latch stdoutSeen")
	}
}

// TestOneShotStreamLatchesSurviveTailEvictionScale proves at scanner
// unit tier (synthetic chunks, not a wire test) that the latch does
// not depend on retained stderr: more than replMaxRetainedBytes
// (16MiB) of filler — before the sentinel, or after it — cannot
// evict or hide the proof, unlike the post-hoc capped-buffer scan
// (F14 mode 2).
func TestOneShotStreamLatchesSurviveTailEvictionScale(t *testing.T) {
	chunk := make([]byte, 64<<10)
	for i := range chunk {
		chunk[i] = 'x'
	}
	total := int64(0)
	feedFiller := func(l *oneShotStreamLatches) {
		for total <= int64(replMaxRetainedBytes)+int64(len(chunk)) {
			l.noteStderr(chunk)
			total += int64(len(chunk))
		}
	}

	// Sentinel AFTER >16MiB of stderr, itself split across chunks.
	l := newOneShotStreamLatches()
	feedFiller(l)
	if l.sentinelSeen() {
		t.Fatal("filler alone must not latch the sentinel")
	}
	l.noteStderr([]byte("tail tfwinclient-eof-"))
	l.noteStderr([]byte("confirmed\n"))
	if !l.sentinelSeen() {
		t.Fatalf("sentinel after >16MiB of stderr (fed %d bytes) did not latch", total)
	}

	// Sentinel BEFORE >16MiB of later stderr stays latched.
	total = 0
	l2 := newOneShotStreamLatches()
	l2.noteStderr([]byte(oneShotEOFSentinel + "\n"))
	feedFiller(l2)
	if !l2.sentinelSeen() {
		t.Fatal("early sentinel latch was lost after >16MiB of later stderr")
	}
}

// TestOneShotDeliveryTimeoutProductionDefault pins the production
// value behind the var seam (ADR-0016): the sshtest retry tests
// shorten oneShotDeliveryTimeout to milliseconds and restore it, so
// without this pin a change to the production default (15s, >18x the
// max observed EOF->sentinel latency) would pass every seam test
// silently. No test in this package runs parallel, and every seam
// user restores via t.Cleanup, so the default is observable here.
//
// This test also pins the production wiring of the oneShotRetryBackoff
// var seam itself — not merely the Base/Cap constants and not merely
// oneShotRetryBackoffForAttempt (which TestOneShotRetryBackoffBounds
// exercises directly). Go func values are not comparable, so identity
// against oneShotRetryBackoffForAttempt cannot be asserted; instead
// the var is drawn through behaviourally. The draws only read the
// var (no setter is called and nothing is mutated or left behind),
// and they fail if the production var were accidentally initialised
// to a zero or constant stub: such a stub stays in bounds but yields
// a single distinct value where the production draw varies.
func TestOneShotDeliveryTimeoutProductionDefault(t *testing.T) {
	if oneShotDeliveryTimeout != 15*time.Second {
		t.Errorf("oneShotDeliveryTimeout = %v, want the production 15s (tests shorten via shortenOneShotDeliveryTimeout and restore)", oneShotDeliveryTimeout)
	}
	if oneShotMaxAttempts != 5 {
		t.Errorf("oneShotMaxAttempts = %d, want 5 (initial + 4 retries, ADR-0016 as amended by F15)", oneShotMaxAttempts)
	}
	if oneShotRetryBackoffBase != 5*time.Second || oneShotRetryBackoffCap != 20*time.Second {
		t.Errorf("oneShotRetryBackoffBase/Cap = %v/%v, want the production 5s/20s (F15 full-jitter bounds)", oneShotRetryBackoffBase, oneShotRetryBackoffCap)
	}
	for _, tc := range []struct {
		nextAttempt int
		bound       time.Duration
	}{
		{2, 5 * time.Second},
		{3, 10 * time.Second},
	} {
		seen := make(map[time.Duration]struct{})
		for i := 0; i < 200; i++ {
			d := oneShotRetryBackoff(tc.nextAttempt)
			if d < 0 || d >= tc.bound {
				t.Fatalf("production var oneShotRetryBackoff(%d) = %v, want within [0, %v) (the production draw through the var seam itself, not oneShotRetryBackoffForAttempt called directly)", tc.nextAttempt, d, tc.bound)
			}
			seen[d] = struct{}{}
		}
		if len(seen) < 2 {
			t.Errorf("production var oneShotRetryBackoff(%d) returned a constant value over 200 draws, want jittered values within [0, %v) (a zero/constant production stub would pass the constants check above but recreate the lockstep waves the jitter exists to destroy)", tc.nextAttempt, tc.bound)
		}
	}
}

// TestOneShotRetryBackoffBounds pins the F15 full-jitter schedule:
// the cap for attempt k>=2 is min(20s, 5s*2^(k-2)) (attempt 2
// [0,5s), 3 [0,10s), 4/5+ [0,20s), initial attempt 0), and the
// production draw (crypto/rand behind the seam) stays inside
// [0, bound) — the implementation is rand.Int over the bound in
// nanoseconds, so the bound endpoint itself is never returned —
// while actually varying across both halves of the range: a stub
// returning the bound, a constant, or a value confined to one half
// would pass a pure bounds check but recreate the lockstep waves
// the jitter exists to destroy. Over 200 uniform draws the chance
// of missing either half is 2^-199 per half, so the half-presence
// assertions cannot flake on a correct implementation.
func TestOneShotRetryBackoffBounds(t *testing.T) {
	caps := []struct {
		nextAttempt int
		wantCap     time.Duration
	}{
		{0, 0},
		{1, 0},
		{2, 5 * time.Second},
		{3, 10 * time.Second},
		{4, 20 * time.Second},
		{5, 20 * time.Second},
		{6, 20 * time.Second},
		{12, 20 * time.Second},
	}
	for _, tc := range caps {
		if got := oneShotRetryBackoffCapForAttempt(tc.nextAttempt); got != tc.wantCap {
			t.Errorf("oneShotRetryBackoffCapForAttempt(%d) = %v, want %v", tc.nextAttempt, got, tc.wantCap)
		}
	}
	for nextAttempt := 2; nextAttempt <= oneShotMaxAttempts; nextAttempt++ {
		bound := oneShotRetryBackoffCapForAttempt(nextAttempt)
		seen := make(map[time.Duration]struct{})
		seenLowerHalf, seenUpperHalf := false, false
		for i := 0; i < 200; i++ {
			d := oneShotRetryBackoffForAttempt(nextAttempt)
			if d < 0 || d >= bound {
				t.Fatalf("oneShotRetryBackoffForAttempt(%d) = %v, want within [0, %v) (rand.Int never returns the bound)", nextAttempt, d, bound)
			}
			seen[d] = struct{}{}
			if d < bound/2 {
				seenLowerHalf = true
			} else {
				seenUpperHalf = true
			}
		}
		if len(seen) < 2 {
			t.Errorf("oneShotRetryBackoffForAttempt(%d) returned a constant value over 200 draws, want jittered values within [0, %v)", nextAttempt, bound)
		}
		if !seenLowerHalf || !seenUpperHalf {
			t.Errorf("oneShotRetryBackoffForAttempt(%d) draws over 200 tries missed a half of [0, %v) (lower=%v upper=%v), want draws spanning the full jitter range", nextAttempt, bound, seenLowerHalf, seenUpperHalf)
		}
	}
	if d := oneShotRetryBackoffForAttempt(1); d != 0 {
		t.Errorf("oneShotRetryBackoffForAttempt(1) = %v, want 0 (initial attempt never backs off)", d)
	}
}

// TestOneShotStreamLatchesRetryPreconditionMatrix pins the EXACT
// retry precondition function (ADR-0016) leg by leg at unit tier.
// The sshtest tier proves the same legs end-to-end (hang-first
// retry, hang-after-sentinel/stdout/ctx/writer-error no-retry); this
// matrix pins canRetryAttempt itself so a refactor dropping one leg
// fails here even for combinations the SSH tier cannot synthesise
// (e.g. a delivery-kind failure with a failed writer).
func TestOneShotStreamLatchesRetryPreconditionMatrix(t *testing.T) {
	writerErr := errors.New("writer boom")
	clean := func() (bool, error) { return true, nil }

	cases := []struct {
		name      string
		kind      oneShotFailKind
		reported  bool
		errFn     func() (bool, error)
		sentinel  bool
		stdout    bool
		wantRetry bool
	}{
		{"delivery kind, writer clean, no latches retries", oneShotFailDeliveryWatchdog, true, clean, false, false, true},
		{"idle kind, writer clean, no latches retries", oneShotFailIdleWatchdog, true, clean, false, false, true},
		{"none kind never retries", oneShotFailNone, true, clean, false, false, false},
		{"other kind never retries", oneShotFailOther, true, clean, false, false, false},
		{"context kind never retries", oneShotFailContext, true, clean, false, false, false},
		{"unreported writer never retries", oneShotFailDeliveryWatchdog, false, func() (bool, error) { return false, nil }, false, false, false},
		{"writer error never retries (delivery)", oneShotFailDeliveryWatchdog, true, func() (bool, error) { return true, writerErr }, false, false, false},
		{"writer error never retries (idle)", oneShotFailIdleWatchdog, true, func() (bool, error) { return true, writerErr }, false, false, false},
		{"sentinel latched never retries (delivery)", oneShotFailDeliveryWatchdog, true, clean, true, false, false},
		{"sentinel latched never retries (idle)", oneShotFailIdleWatchdog, true, clean, true, false, false},
		{"stdout latched never retries (delivery)", oneShotFailDeliveryWatchdog, true, clean, false, true, false},
		{"stdout latched never retries (idle)", oneShotFailIdleWatchdog, true, clean, false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newOneShotStreamLatches()
			if tc.sentinel {
				l.noteStderr([]byte(oneShotEOFSentinel))
			}
			if tc.stdout {
				l.noteStdout([]byte("x"))
			}
			reported, werr := tc.errFn()
			if reported != tc.reported {
				t.Fatalf("fixture mismatch: errFn reported=%v, case wants %v", reported, tc.reported)
			}
			if got := l.canRetryAttempt(tc.kind, reported, werr); got != tc.wantRetry {
				t.Errorf("canRetryAttempt(kind=%d, reported=%v, err=%v, sentinel=%v, stdout=%v) = %v, want %v",
					tc.kind, reported, werr, l.sentinelSeen(), l.stdoutSeen(), got, tc.wantRetry)
			}
		})
	}
}

// TestExtractLastJSONLinePreservesNonASCII pins the Go half of the #102 fix:
// once the remote host emits UTF-8, the envelope must reach encoding/json
// byte-for-byte. extractLastJSONLine only picks and trims lines, it never
// transcodes or re-escapes, so a multi-byte payload must come back verbatim —
// the corruption it cannot repair happened on the Windows side, before these
// bytes existed.
func TestExtractLastJSONLinePreservesNonASCII(t *testing.T) {
	const envelope = `{"ok":true,"data":{"description":"Service café — naïve ✓ Ünïcødé"}}`
	if len(envelope) == len([]rune(envelope)) {
		t.Fatal("test envelope is pure ASCII, it would not exercise multi-byte handling")
	}
	cases := []struct{ name, in string }{
		{"only envelope", envelope + "\n"},
		{"after a PS warning", "WARNING: la description a été tronquée\n" + envelope + "\r\n"},
		{"last of several", `{"ok":true,"data":{"description":"ümlaut"}}` + "\n" + envelope + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractLastJSONLine(tc.in); got != envelope {
				t.Errorf("extractLastJSONLine returned %q (%d bytes), want %q (%d bytes)", got, len(got), envelope, len(envelope))
			}
		})
	}
}

// TestJSONUnmarshalPreservesNonASCIIIntoStateStructs is the other half of the
// #102 decode-side guard: the unexported structs the resources read from the
// envelope must keep multi-byte text exactly as emitted. Neither struct nor
// encoding/json normalises anything, so a mangled description on the wire
// surfaces verbatim as a drifted attribute in state.
func TestJSONUnmarshalPreservesNonASCIIIntoStateStructs(t *testing.T) {
	t.Run("stateData", func(t *testing.T) {
		const desc = "Gestionnaire de vulnerabilities — ✓"
		var d stateData
		if err := json.Unmarshal([]byte(`{"name":"WinDefend","description":"`+desc+`","hostname":"WIN01"}`), &d); err != nil {
			t.Fatalf("unmarshal stateData: %v", err)
		}
		if d.Description != desc {
			t.Errorf("stateData.Description = %q, want %q", d.Description, desc)
		}
		if got := normaliseState(&d); got.Description != desc {
			t.Errorf("normaliseState description = %q, want %q", got.Description, desc)
		}
	})
	t.Run("psLocalGroup", func(t *testing.T) {
		const desc = "Utilisateurs du domaine — Ünïcødé ✓"
		var g psLocalGroup
		if err := json.Unmarshal([]byte(`{"Name":"Ops","Description":"`+desc+`","SID":{"Value":"S-1-5-32-544"}}`), &g); err != nil {
			t.Fatalf("unmarshal psLocalGroup: %v", err)
		}
		if g.Description != desc {
			t.Errorf("psLocalGroup.Description = %q, want %q", g.Description, desc)
		}
	})
}

// TestReplBootstrapCommandConstantLength is the core regression guard for
// #39: the command line must be small and independent of the script size,
// since the script never rides on the command line — the REPL loop keeps
// that guarantee for every call, not just the first.
func TestReplBootstrapCommandConstantLength(t *testing.T) {
	cmd := replBootstrapCommand()
	// The REPL bootstrap is a fixed script (loop, framing, handshake) so it
	// is naturally longer than the old one-shot bootstrap, but it must stay
	// well clear of Windows' ~8191-char command-line limit (#39) and, above
	// all, never grow with whatever script gets sent later.
	if len(cmd) >= 4096 {
		t.Fatalf("bootstrap command unexpectedly long: %d chars", len(cmd))
	}
	if cmd2 := replBootstrapCommand(); cmd != cmd2 {
		t.Fatalf("replBootstrapCommand is not deterministic")
	}
}

func TestReplBootstrapCommandExcludesScript(t *testing.T) {
	// A large script that would blow past Windows' ~8191-char command-line
	// limit if inlined as -EncodedCommand (base64 of UTF-16LE ~= 2.7x).
	large := strings.Repeat("Get-Service -Name 'svc';", 4000) // ~96 KB
	cmd := replBootstrapCommand()
	if strings.Contains(cmd, encodePowerShell(large)) {
		t.Fatal("bootstrap command must not contain any script payload")
	}
	if len(cmd) >= 8191 {
		t.Fatalf("command line %d chars exceeds Windows limit", len(cmd))
	}
}

func TestEncodeReplRequestLayout(t *testing.T) {
	cases := []struct {
		name   string
		script string
		secret string
	}{
		{"no secret", "Get-Service", ""},
		{"secret line", "$p=[Console]::In.ReadLine()", "s3cr3t-pÄss"},
		{"json blob", "$raw=[Console]::In.ReadToEnd()", `{"names":["a","b"],"opts":{"x":1}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := encodeReplRequest(tc.script, tc.secret)
			line1, rest, found := strings.Cut(raw, "\n")
			if !found {
				t.Fatal("request has no newline separating script from secret")
			}
			if got := decodePowerShell(t, line1); got != tc.script {
				t.Errorf("line 1 decodes to %q, want %q", got, tc.script)
			}
			line2, remainder, found := strings.Cut(rest, "\n")
			if !found {
				t.Fatal("request has no newline terminating the secret line")
			}
			if remainder != "" {
				t.Errorf("unexpected trailing data after secret line: %q", remainder)
			}
			gotSecret, err := base64.StdEncoding.DecodeString(line2)
			if err != nil {
				t.Fatalf("secret line is not base64: %v", err)
			}
			if string(gotSecret) != tc.secret {
				t.Errorf("secret = %q, want %q", gotSecret, tc.secret)
			}
		})
	}
}
