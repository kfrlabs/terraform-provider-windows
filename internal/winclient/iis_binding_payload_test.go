// Binding create/update payload size pins (issue #615, F06 attempt 2).
//
// The binding create envelope is the dominant victim of the
// Win32-OpenSSH one-shot stdin stall (27/29 aborted ops in lab run
// 2701011849): its assembled script is ~37.6KB, i.e. ~100KB of
// base64(UTF-16LE) stdin — well above the ~64KB server channel window
// where delivery starts stalling. Attempt 2 fixes delivery in the
// transport (writeOneShotStdin chunked/paced StdinPipe writes); the
// script itself was NOT shrunk below the stall zone: the create body
// carries pinned #743/#690 hostile-header machinery (post-bind
// sslFlags re-assertion, netsh fallback, rollback) whose script-text
// pins forbid the dedup/dead-branch removal that a <64KB stdin would
// need (script <= ~24KB). The measured create and update payloads are
// therefore ceiling-pinned here (ceilings only, no floor): a future
// script change must move these numbers consciously, and growth past a
// ceiling fails loudly instead of silently re-entering deeper into the
// stall zone. Update — the largest envelope at ~206KB stdin — is pinned
// too so its growth is conscious, even though the paced writer is
// size-agnostic. For scale, the other measured (unpinned) envelopes at
// attempt-2 baseline: binding delete ~44KB, binding read ~24KB, site
// create ~34KB, app-pool create ~22-23KB (incl. the stdin-password
// variant).
package winclient

import (
	"context"
	"strings"
	"testing"
)

// captureBindingUpdateStdinSize runs one binding Update through the
// fake transport (via captureIISBindingUpdateScript, the existing
// stubIISRun seam) and returns the one-shot stdin size the real
// transport would deliver.
func captureBindingUpdateStdinSize(t *testing.T, in IISBindingInput) int {
	t.Helper()
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	return len(composeOneShotStdin(captureIISBindingUpdateScript(t, c, in), ""))
}

// captureBindingCreateStdinSize runs one binding Create through the
// fake transport and returns the one-shot stdin size (base64 script
// line + newline + empty secret) the real transport would deliver.
func captureBindingCreateStdinSize(t *testing.T, in IISBindingInput) int {
	t.Helper()
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()
	if _, err := c.Create(context.Background(), in); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if gotScript == "" {
		t.Fatal("fake runner captured no create script")
	}
	return len(composeOneShotStdin(gotScript, ""))
}

func TestIISBindingCreate_PayloadSizePin(t *testing.T) {
	noSNI := false
	sni := true
	thumb := strings.Repeat("A", 40)

	httpIn := IISBindingInput{
		SiteName: "web", Protocol: "http", IPAddress: "*",
		Port: 80, HostHeader: "example.com", RequireSNI: &noSNI,
	}
	// Measured attempt-2 baseline: 100,385 bytes stdin. Ceiling leaves
	// ~0.6% headroom for name-length-neutral script edits only.
	if n := captureBindingCreateStdinSize(t, httpIn); n > 101_000 {
		t.Errorf("binding-create-http stdin = %d bytes, want <= 101000 (F06 payload pin; a larger envelope needs a conscious pin update and lab re-validation)", n)
	} else {
		t.Logf("binding-create-http stdin = %d bytes", n)
	}

	httpsIn := IISBindingInput{
		SiteName: "web", Protocol: "https", IPAddress: "*",
		Port: 443, HostHeader: "example.com", RequireSNI: &sni,
		CertificateThumbprint: &thumb, CertificateStoreName: "My",
	}
	// Measured attempt-2 baseline: 100,493 bytes stdin.
	if n := captureBindingCreateStdinSize(t, httpsIn); n > 101_500 {
		t.Errorf("binding-create-https-bind stdin = %d bytes, want <= 101500 (F06 payload pin; a larger envelope needs a conscious pin update and lab re-validation)", n)
	} else {
		t.Logf("binding-create-https-bind stdin = %d bytes", n)
	}
}

func TestIISBindingUpdate_PayloadSizePin(t *testing.T) {
	sni := true
	thumb := strings.Repeat("A", 40)
	httpsIn := IISBindingInput{
		SiteName: "web", Protocol: "https", IPAddress: "*",
		Port: 443, HostHeader: "example.com", RequireSNI: &sni,
		CertificateThumbprint: &thumb, CertificateStoreName: "My",
	}
	// Measured attempt-2 baseline: 206,521 bytes stdin (the largest IIS
	// envelope). Ceiling leaves ~0.5% headroom; pacing is size-agnostic,
	// so this is a conscious-growth tripwire, not a correctness bound.
	if n := captureBindingUpdateStdinSize(t, httpsIn); n > 207_500 {
		t.Errorf("binding-update-https-bind stdin = %d bytes, want <= 207500 (F06 payload pin; a larger envelope needs a conscious pin update and lab re-validation)", n)
	} else {
		t.Logf("binding-update-https-bind stdin = %d bytes", n)
	}
}
