// Binding create/update payload size pins (issue #615, F06).
//
// The binding create envelope is the dominant victim of the
// Win32-OpenSSH one-shot stdin stall (27/29 aborted ops in lab run
// 2701011849): its assembled script is ~37.6KB, i.e. ~100KB of
// base64(UTF-16LE) stdin. Lab triage (run 2701012237, F12) discriminated
// the stall locus as the bootstrap's single >64KB [Console]::In.ReadLine
// — not client write pacing (attempt 2, refuted: the writer completes
// every byte in <1ms/Write in stalled calls too) — and the attempt-3
// fix frames that stdin as <=6144-char lines plus an empty-line
// terminator (composeOneShotStdin), adding one newline per line plus
// the terminator. The script itself was NOT shrunk: the create body
// carries pinned #743/#690 hostile-header machinery (post-bind
// sslFlags re-assertion, netsh fallback, rollback) whose script-text
// pins forbid the dedup/dead-branch removal that a <64KB stdin would
// need (script <= ~24KB). The measured create and update payloads are
// therefore ceiling-pinned here (ceilings only, no floor): a future
// script change must move these numbers consciously. Attempt-3 measured
// baselines (framed stdin): create-http 100,398 bytes, create-https-bind
// 100,510 bytes, update-https-bind 206,555 bytes (the largest envelope;
// framing adds one newline per 6144-char line plus the terminator over
// the single-line form — ceilings unchanged, the growth fits the
// existing headroom). Update is pinned
// too so its growth is conscious, even though the framed transport is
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
// fake transport and returns the framed one-shot stdin size (base64
// script lines + empty-line terminator + empty secret) the real
// transport would deliver.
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
	// Measured framed stdin sizes (attempt-3 baselines:
	// binding-create http 100,398 bytes, binding-create
	// https-bind 100,510 bytes, binding-update https-bind
	// 206,555 bytes). This pin's port-80 http input logs
	// 100,402 bytes (4-byte port-substitution variance).
	// Framing adds ⌈base64chars/6144⌉ newline bytes + 1
	// terminator byte over the single-line form; no precise
	// single-line baseline is asserted here (it varies by a
	// few bytes with port substitution). Ceiling 101,000
	// unchanged.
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
	// Measured attempt-3 baseline: 100,510 bytes framed stdin (attempt-2
	// single-line 100,493; +17 framing newline/terminator bytes).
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
	// Measured attempt-3 baseline: 206,555 bytes framed stdin (attempt-2
	// single-line 206,521; +34 framing newline/terminator bytes; the
	// largest IIS envelope). Ceiling leaves ~0.5% headroom; the framed
	// transport is size-agnostic, so this is a conscious-growth
	// tripwire, not a correctness bound.
	if n := captureBindingUpdateStdinSize(t, httpsIn); n > 207_500 {
		t.Errorf("binding-update-https-bind stdin = %d bytes, want <= 207500 (F06 payload pin; a larger envelope needs a conscious pin update and lab re-validation)", n)
	} else {
		t.Logf("binding-update-https-bind stdin = %d bytes", n)
	}
}
