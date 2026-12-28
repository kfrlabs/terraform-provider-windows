// Package provider — #617 C2/C3 behavioural tests for downloadSource.
//
// C2: every downloadSource error path (invalid URL, transport failure,
// HTTP 4xx/5xx, oversized body, *url.Error sanitisation) must carry only
// the redacted URL (scheme+host+path) and never userinfo or query.
// C3: redirects must strip configured source_url_headers on hostname
// change or https->http downgrade, keep them same-host, and cap at 10.
// Servers record the headers they actually received (mutex-guarded), so
// these are behavioural assertions over real HTTP, not code-text pins.
package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

const (
	secret617User = "user617"
	secret617Pass = "s3cret617"
	secret617Sig  = "zzz617"
	secret617Tok  = "token617"
)

// assertNoSecrets617 fails if err's message, or any error in its unwrap
// chain, contains a forbidden secret substring.
func assertNoSecrets617(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	chain := err.Error()
	for e := err; e != nil; e = errors.Unwrap(e) {
		chain += "\n" + e.Error()
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(chain, s) {
			t.Errorf("error leaks %q:\n%s", s, chain)
		}
	}
}

func assertContains617(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not contain %q", err.Error(), want)
	}
}

// secretURLForServer617 injects userinfo+query into an httptest server URL,
// returning the crafted raw URL and its redacted form.
func secretURLForServer617(t *testing.T, srvURL, path string) (raw, redacted string) {
	t.Helper()
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	u.User = url.UserPassword(secret617User, secret617Pass)
	u.Path = path
	u.RawQuery = "sig=" + secret617Sig
	u.Fragment = "frag617"
	raw = u.String()
	redacted = winclient.RedactSourceURL(raw)
	return raw, redacted
}

func serverPort617(t *testing.T, srvURL string) string {
	t.Helper()
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	if u.Port() == "" {
		t.Fatalf("server URL %q has no port", srvURL)
	}
	return u.Port()
}

// --- C2: redaction in downloadSource errors -------------------------------

func TestDownloadSource617_InvalidURLRedacted(t *testing.T) {
	raw := "https://user617:s3cret617@host.example/%zz?token=token617&sig=zzz617"
	_, err := downloadSource(context.Background(), raw, nil, false)
	if err == nil {
		t.Fatal("expected error for invalid URL, got nil")
	}
	assertContains617(t, err, "[invalid source_url]")
	assertNoSecrets617(t, err, secret617Pass, secret617Sig, secret617Tok, "sig=", "token=", secret617User)
}

func TestDownloadSource617_TransportFailureRedacted(t *testing.T) {
	// Reserve then release a port so dials are refused fast.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	port := serverPort617(t, srv.URL)
	srv.Close()

	raw := fmt.Sprintf("http://user617:s3cret617@127.0.0.1:%s/file?sig=zzz617", port)
	redacted := "http://127.0.0.1:" + port + "/file"
	_, err := downloadSource(context.Background(), raw, nil, false)
	if err == nil {
		t.Fatal("expected transport error, got nil")
	}
	assertContains617(t, err, redacted)
	assertNoSecrets617(t, err, secret617Pass, secret617Sig, "sig=", secret617User)
	// The wrapped *url.Error must itself be sanitised: URL field redacted.
	var uerr *url.Error
	if !errors.As(err, &uerr) {
		t.Fatalf("expected *url.Error in chain, got %T: %v", err, err)
	}
	if uerr.URL != redacted {
		t.Errorf("*url.Error.URL = %q, want redacted %q", uerr.URL, redacted)
	}
}

func TestDownloadSource617_HTTP404Redacted(t *testing.T) {
	srv, _ := downloadTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	})
	raw, redacted := secretURLForServer617(t, srv.URL, "/file")
	_, err := downloadSource(context.Background(), raw, nil, false)
	assertContains617(t, err, redacted)
	assertContains617(t, err, "404")
	assertNoSecrets617(t, err, secret617Pass, secret617Sig, "sig=", secret617User)
}

func TestDownloadSource617_HTTP500Redacted(t *testing.T) {
	srv, calls := downloadTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	})
	raw, redacted := secretURLForServer617(t, srv.URL, "/file")
	_, err := downloadSource(context.Background(), raw, nil, false)
	assertContains617(t, err, redacted)
	assertContains617(t, err, "500")
	assertNoSecrets617(t, err, secret617Pass, secret617Sig, "sig=", secret617User)
	if calls.Load() != int32(fileDownloadAttempts) {
		t.Errorf("500 requests = %d, want %d (retries)", calls.Load(), fileDownloadAttempts)
	}
}

// repeatingReader617 produces an unbounded stream without allocating it.
type repeatingReader617 struct{ b byte }

func (r *repeatingReader617) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestDownloadSource617_OversizedBodyRedacted(t *testing.T) {
	raw := "https://user617:s3cret617@host.example/big.bin?sig=zzz617"
	redacted := winclient.RedactSourceURL(raw)
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(io.LimitReader(&repeatingReader617{b: 'x'}, winclient.FileMaxContentBytes+1024)),
	}
	_, retryable, err := readDownloadBody(resp, redacted)
	if err == nil {
		t.Fatal("expected oversized-body error, got nil")
	}
	if retryable {
		t.Error("oversized body must be non-retryable")
	}
	assertContains617(t, err, redacted)
	assertNoSecrets617(t, err, secret617Pass, secret617Sig, "sig=", secret617User)
}

func TestSanitizeDownloadError617(t *testing.T) {
	raw := "https://user617:s3cret617@host.example/file?sig=zzz617"
	redacted := winclient.RedactSourceURL(raw)
	if redacted != "https://host.example/file" {
		t.Fatalf("setup: redacted = %q", redacted)
	}
	other := "https://user617:s3cret617@host.example/other?sig=zzz617"
	synth := &url.Error{Op: "Get", URL: other, Err: errors.New("dial failed for " + raw + " via " + other)}
	out := sanitizeDownloadError(synth, raw, redacted)
	assertNoSecrets617(t, out, secret617Pass, secret617Sig, "sig=", secret617User)
	assertContains617(t, out, redacted)
	var uerr *url.Error
	if !errors.As(out, &uerr) {
		t.Fatalf("expected *url.Error, got %T", out)
	}
	if uerr.URL != redacted {
		t.Errorf("*url.Error.URL = %q, want %q", uerr.URL, redacted)
	}
	if uerr.Op != "Get" {
		t.Errorf("*url.Error.Op = %q, want preserved %q", uerr.Op, "Get")
	}

	// Non-URL error embedding the raw URL is scrubbed too.
	out2 := sanitizeDownloadError(errors.New("boom "+raw), raw, redacted)
	assertNoSecrets617(t, out2, secret617Pass, secret617Sig)
	assertContains617(t, out2, redacted)

	// An inner error without any URL is preserved verbatim (errors.Is).
	sentinel := errors.New("context deadline exceeded")
	out3 := sanitizeDownloadError(&url.Error{Op: "Get", URL: raw, Err: sentinel}, raw, redacted)
	if !errors.Is(out3, sentinel) {
		t.Errorf("clean inner error must be preserved, got %v", out3)
	}
	assertNoSecrets617(t, out3, secret617Pass, secret617Sig)
}

// --- C3: redirect header policy (behavioural, recorded server-side) ------

type headerRecorder617 struct {
	mu      sync.Mutex
	headers []http.Header
	paths   []string
}

func (r *headerRecorder617) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.headers = append(r.headers, req.Header.Clone())
	r.paths = append(r.paths, req.URL.Path)
}

func (r *headerRecorder617) snapshot() ([]http.Header, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]http.Header(nil), r.headers...), append([]string(nil), r.paths...)
}

func TestDownloadSource617_CrossHostnameRedirectStripsHeaders(t *testing.T) {
	target := &headerRecorder617{}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target.record(r)
		_, _ = w.Write([]byte("cross-body"))
	}))
	t.Cleanup(srv2.Close)

	first := &headerRecorder617{}
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.record(r)
		// 127.0.0.1 -> localhost: different Hostname() string, same loopback.
		http.Redirect(w, r, "http://localhost:"+serverPort617(t, srv2.URL)+"/final", http.StatusFound)
	}))
	t.Cleanup(srv1.Close)

	headers := map[string]string{"X-Api-Key": "secret617key", "Authorization": "Bearer secret617tok"}
	body, err := downloadSource(context.Background(), srv1.URL+"/start", headers, false)
	if err != nil {
		t.Fatalf("downloadSource cross-host redirect: %v", err)
	}
	if string(body) != "cross-body" {
		t.Errorf("body = %q, want %q", body, "cross-body")
	}
	if got, _ := first.snapshot(); len(got) != 1 || got[0].Get("X-Api-Key") != "secret617key" {
		t.Errorf("first hop must carry configured header, got %v", got)
	}
	got, paths := target.snapshot()
	if len(got) != 1 {
		t.Fatalf("cross-host target requests = %d (%v), want 1", len(got), paths)
	}
	if v := got[0].Get("X-Api-Key"); v != "" {
		t.Errorf("cross-host redirect leaked X-Api-Key %q to target", v)
	}
	if v := got[0].Get("Authorization"); v != "" {
		t.Errorf("cross-host redirect leaked Authorization %q to target", v)
	}
}

func TestDownloadSource617_SameHostRedirectKeepsHeaders(t *testing.T) {
	rec := &headerRecorder617{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("same-body"))
	}))
	t.Cleanup(srv.Close)

	headers := map[string]string{"X-Api-Key": "secret617key"}
	body, err := downloadSource(context.Background(), srv.URL+"/start", headers, false)
	if err != nil {
		t.Fatalf("downloadSource same-host redirect: %v", err)
	}
	if string(body) != "same-body" {
		t.Errorf("body = %q, want %q", body, "same-body")
	}
	got, paths := rec.snapshot()
	if len(got) != 2 {
		t.Fatalf("requests = %d (%v), want 2 (/start + /final)", len(got), paths)
	}
	for i, h := range got {
		if h.Get("X-Api-Key") != "secret617key" {
			t.Errorf("request %d (%s) missing configured header, got %q", i, paths[i], h.Get("X-Api-Key"))
		}
	}
}

func TestDownloadSource617_HTTPSDowngradeStripsHeaders(t *testing.T) {
	plainRec := &headerRecorder617{}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainRec.record(r)
		_, _ = w.Write([]byte("plain-body"))
	}))
	t.Cleanup(plain.Close)

	tlsRec := &headerRecorder617{}
	srvTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsRec.record(r)
		http.Redirect(w, r, plain.URL+"/final", http.StatusFound)
	}))
	t.Cleanup(srvTLS.Close)

	headers := map[string]string{"X-Api-Key": "secret617key", "Authorization": "Bearer secret617tok"}
	body, err := downloadSource(context.Background(), srvTLS.URL+"/start", headers, true)
	if err != nil {
		t.Fatalf("downloadSource https->http downgrade: %v", err)
	}
	if string(body) != "plain-body" {
		t.Errorf("body = %q, want %q", body, "plain-body")
	}
	if got, _ := tlsRec.snapshot(); len(got) != 1 || got[0].Get("X-Api-Key") != "secret617key" {
		t.Errorf("TLS first hop must carry configured header, got %v", got)
	}
	got, _ := plainRec.snapshot()
	if len(got) != 1 {
		t.Fatalf("plain target requests = %d, want 1", len(got))
	}
	if v := got[0].Get("X-Api-Key"); v != "" {
		t.Errorf("https->http downgrade leaked X-Api-Key %q", v)
	}
	if v := got[0].Get("Authorization"); v != "" {
		t.Errorf("https->http downgrade leaked Authorization %q", v)
	}
}

func TestDownloadSource617_RedirectLoopCappedAndRedacted(t *testing.T) {
	rec := &headerRecorder617{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	raw, redacted := secretURLForServer617(t, srv.URL, "/loop")
	headers := map[string]string{"X-Api-Key": "secret617key"}
	_, err := downloadSource(context.Background(), raw, headers, false)
	if err == nil {
		t.Fatal("expected redirect-cap error, got nil")
	}
	assertContains617(t, err, "stopped after 10 redirects")
	assertNoSecrets617(t, err, secret617Pass, secret617Sig, "sig=", secret617User, redacted+"?sig")
	if _, paths := rec.snapshot(); len(paths) < 10 {
		t.Errorf("loop server saw %d requests, want at least 10 before cap", len(paths))
	}
}

func TestDownloadSource617_NoHeadersCrossHostRedirectSucceeds(t *testing.T) {
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("nohdr-body"))
	}))
	t.Cleanup(srv2.Close)
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+serverPort617(t, srv2.URL)+"/final", http.StatusFound)
	}))
	t.Cleanup(srv1.Close)

	body, err := downloadSource(context.Background(), srv1.URL+"/start", nil, false)
	if err != nil {
		t.Fatalf("downloadSource no-headers cross-host redirect: %v", err)
	}
	if string(body) != "nohdr-body" {
		t.Errorf("body = %q, want %q", body, "nohdr-body")
	}
}
