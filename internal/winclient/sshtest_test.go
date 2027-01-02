package winclient

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// This file provides a real, in-process SSH server for transport tests.
//
// It is not a mock: it speaks the wire protocol through x/crypto/ssh's server
// side, so the handshake, key exchange, host key presentation and publickey /
// password authentication are genuine protocol exchanges. That is what makes
// it meaningful for testing host key verification — the client has no idea it
// is talking to a test.
//
// What it deliberately does NOT emulate is PowerShell itself: instead of
// running powershell.exe, it speaks the REPL wire protocol
// (session.go) directly — a ready handshake, then one framed canned response
// per request it reads — so it can play the role of the persistent REPL
// bootstrap without a Windows host. Each request it decodes is recorded so
// tests can assert on what the client sent.

// testServerOptions configures one in-process SSH server.
type testServerOptions struct {
	// authorizedKey, when set, is the only public key the server accepts.
	// Leaving it nil disables publickey authentication entirely.
	authorizedKey ssh.PublicKey
	// password, when non-empty, enables password authentication.
	password string

	// stdout/stderr/status are the canned REPL response served for every
	// request, unless dropAfterCalls cuts the session short first.
	stdout string
	stderr string
	status int

	// dropAfterCalls, when > 0, closes the SSH channel after that many
	// requests have been served (without responding to the next one),
	// simulating a session that dies mid-use — for recovery tests.
	dropAfterCalls int

	// dropIdleAfterCalls, when > 0, closes the SSH channel right after the
	// response for that many requests, while the session is idle between
	// calls. The next call's write then fails (request never reached the
	// REPL), which is the only case where a transparent retry is safe
	// (#171). Unlike dropAfterCalls — which records the next request and
	// then drops without responding (outcome unknown, must not be
	// replayed) — this simulates a stale session (idle timeout, crashed
	// remote) that died before the next request was sent.
	dropIdleAfterCalls int

	// stderrBeforeEndMarker, when true, writes the canned stderr BEFORE the
	// stdout end marker, matching the real bootstrap's ordering (the script
	// writes its stderr while it runs, before the bootstrap emits the stdout
	// end marker). The default writes stderr after the stdout end marker.
	stderrBeforeEndMarker bool

	// oneShot, when true, speaks the fallback one-shot protocol instead of
	// the REPL: it reads a single base64 script line plus the raw stdin
	// remainder, serves the canned response once, and exits with status.
	// It models one powershell.exe process per call (pre-#81 transport).
	oneShot bool

	// oneShotStreamDelay, when > 0 in one-shot mode, streams the canned
	// stdout one line at a time with this delay between lines instead of
	// all at once, so cancellation can land mid-stream — for the
	// runOneShot cancellation race test (#172).
	oneShotStreamDelay time.Duration

	// oneShotHang, when true in one-shot mode, records the request and
	// then never responds on the exec channel, simulating a remote
	// process the server never reaps (observed live: an orphaned
	// powershell.exe holding the channel open after a wedged
	// Invoke-DscResource). session.Close cannot unblock the client
	// there; runOneShot must still report the context deadline via
	// oneShotCancelGrace instead of wedging the per-resource timeout.
	oneShotHang bool

	// oneShotHangPrefix, when non-empty, is written to stderr before the
	// oneShotHangUntilClose hang below, modelling the 11-byte
	// "#< CLIXML\r\n" prologue powershell.exe 5.1 emits at startup on a
	// stalled one-shot call (F01/F02, #615 acceptance).
	oneShotHangPrefix string

	// oneShotHangStdoutPrefix, when non-empty, is written to STDOUT
	// before the oneShotHangUntilClose hang below (#615 attempt 2):
	// models a script that emitted progress on stdout and then hung —
	// the stdoutSeen latch must block the sentinel-gated retry
	// exactly like a latched sentinel does.
	oneShotHangStdoutPrefix string

	// oneShotHangUntilClose, when true in one-shot mode, writes the
	// optional prefix and then hangs until the client closes the channel
	// (the channel request stream ends) instead of sleeping a fixed 30s,
	// so an idle-watchdog abort test can prove session teardown promptly
	// without the test server cleanup waiting out a sleep.
	oneShotHangUntilClose bool

	// oneShotEmitEOFSentinel, when true in one-shot mode, writes the
	// oneShotEOFSentinel line to stderr at the simulated post-ReadToEnd
	// point (immediately after the mirror's remainder ReadAll returns,
	// before serving or hanging), modelling the real bootstraps'
	// [Console]::Error.WriteLine sentinel (F13 option 1 attribution
	// step, #615 resume attempt 1). Default off preserves the historical
	// canned stderr shapes (e.g. the 11-byte CLIXML hang-prologue byte
	// counts some watchdog tests pin).
	oneShotEmitEOFSentinel bool

	// oneShotHangFirstSessions, when > 0, limits the hang-until-close
	// behaviour to the first N one-shot sessions; later sessions serve
	// the canned response normally. Zero keeps the historical
	// hang-every-session behaviour. Lets a test prove a wedged first
	// call (watchdog abort) leaves no leaked client-side grant behind:
	// the next call on the same client must proceed and succeed.
	oneShotHangFirstSessions int

	// rejectExec, when true, replies failure to the exec channel request
	// instead of accepting it, so the client's session.Start fails. Lets
	// a test prove the one-shot stdin writer goroutine (gated on the exec
	// being accepted) still exits instead of parking forever (issue #615
	// F06 attempt 2).
	rejectExec bool

	// oneShotExitEarly, when true in one-shot mode, sends exit-status 0
	// and closes the channel WITHOUT reading any stdin: the remote
	// process died before consuming the script payload. Lets a test
	// prove a pure stdin delivery failure (remote exit 0, payload never
	// delivered) surfaces as an error instead of success (issue #615
	// F06 attempt 2).
	oneShotExitEarly bool

	// refusePwsh, when true, drops any exec channel whose command starts
	// with pwsh.exe without responding, simulating a host with no
	// PowerShell 7 (Windows PowerShell 5.1 only). The client's persistent
	// session handshake then fails and it must fall back to one-shot.
	refusePwsh bool

	// announceLanguageMode overrides the language mode announced on the
	// LANG handshake line. Empty means FullLanguage (the healthy default);
	// tests set it to ConstrainedLanguage (or another non-FullLanguage
	// value) to prove the client fails closed without falling back.
	announceLanguageMode string

	// responseDelay, when > 0, pauses before serving each canned response
	// while the request counts as in-flight, so concurrent callers overlap
	// deterministically — for pool-concurrency tests (issue #180).
	responseDelay time.Duration

	// bareMarkers, when true, emits the legacy bare end markers instead of
	// the nonce-qualified ones, to prove the client ignores them (fail
	// closed) rather than mis-framing the response.
	bareMarkers bool

	// hostSigners, when set, replaces the default single ed25519 host key
	// with these signers (e.g. a multi-key server for issue #393). Nil
	// keeps the historical single-ed25519 server so existing callers are
	// unaffected.
	hostSigners []ssh.Signer

	// freezeAfterCalls, when > 0, makes the session go silent after serving
	// that many requests: it keeps the channel and connection open but
	// answers neither data nor channel requests, like a half-open
	// connection whose peer vanished without a FIN (#342).
	freezeAfterCalls int
}

// testRequest is one decoded REPL request the server received.
type testRequest struct {
	scriptB64 string
	secretB64 string
}

// testServer is a running in-process SSH server listening on loopback.
type testServer struct {
	Addr    string
	Port    int
	HostKey ssh.PublicKey
	// HostKeys holds every host key the server offers, in signer order.
	// HostKey above is HostKeys[0], kept so single-key callers are
	// unaffected.
	HostKeys []ssh.PublicKey

	listener net.Listener
	wg       sync.WaitGroup

	mu           sync.Mutex
	command      string
	requests     []testRequest
	connections  int
	authAttempts []string
	// active counts requests currently being served across every
	// connection; maxActive is the high-water mark. For pool-concurrency
	// tests (issue #180): the REPL is sequential per connection, so active
	// is the number of pooled sessions in use at that instant.
	active    int
	maxActive int
	// oneShotSessions counts one-shot sessions served so far (guarded by
	// mu); backs the oneShotHangFirstSessions test option.
	oneShotSessions int
}

// oneShotShouldHang reports whether the current one-shot session must
// hang (see oneShotHangFirstSessions): firstN <= 0 hangs every session,
// otherwise only the first firstN sessions hang.
func (s *testServer) oneShotShouldHang(firstN int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oneShotSessions++
	return firstN <= 0 || s.oneShotSessions <= firstN
}

// tcpAddr asserts a listener address is TCP (always true for 127.0.0.1:0
// listeners) and fails the test otherwise instead of panicking.
func tcpAddr(t *testing.T, ln net.Listener) *net.TCPAddr {
	t.Helper()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", addr)
	}
	return addr
}

// startTestServer boots a server on 127.0.0.1 and tears it down with the test.
func startTestServer(t *testing.T, opts testServerOptions) *testServer {
	t.Helper()

	signers, hostPubs := opts.hostSigners, []ssh.PublicKey(nil)
	if len(signers) == 0 {
		hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate host key: %v", err)
		}
		hostSigner, err := ssh.NewSignerFromKey(hostPriv)
		if err != nil {
			t.Fatalf("host signer: %v", err)
		}
		hostPubKey, err := ssh.NewPublicKey(hostPub)
		if err != nil {
			t.Fatalf("host public key: %v", err)
		}
		signers = []ssh.Signer{hostSigner}
		hostPubs = []ssh.PublicKey{hostPubKey}
	} else {
		for _, signer := range signers {
			hostPubs = append(hostPubs, signer.PublicKey())
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	s := &testServer{
		Addr:     ln.Addr().String(),
		Port:     tcpAddr(t, ln).Port,
		HostKey:  hostPubs[0],
		HostKeys: hostPubs,
		listener: ln,
	}

	cfg := &ssh.ServerConfig{
		AuthLogCallback: func(conn ssh.ConnMetadata, method string, err error) {
			s.mu.Lock()
			s.authAttempts = append(s.authAttempts, method)
			s.mu.Unlock()
		},
	}
	for _, signer := range signers {
		cfg.AddHostKey(signer)
	}

	if opts.authorizedKey != nil {
		want := string(opts.authorizedKey.Marshal())
		cfg.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == want {
				return &ssh.Permissions{}, nil
			}
			return nil, errAuthFailed
		}
	}
	if opts.password != "" {
		cfg.PasswordCallback = func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == opts.password {
				return &ssh.Permissions{}, nil
			}
			return nil, errAuthFailed
		}
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serveConn(conn, cfg, opts)
			}()
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

var errAuthFailed = &authError{}

type authError struct{}

func (*authError) Error() string { return "authentication failed" }

func (s *testServer) serveConn(conn net.Conn, cfg *ssh.ServerConfig, opts testServerOptions) {
	defer func() { _ = conn.Close() }()

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return // handshake or auth failure: the client-side assertion covers it
	}
	defer func() { _ = sshConn.Close() }()
	go ssh.DiscardRequests(reqs)

	s.mu.Lock()
	s.connections++
	s.mu.Unlock()

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			return
		}
		s.handleSession(ch, chReqs, opts)
	}
}

// langMode returns the language mode the fake REPL announces on its LANG
// handshake line: the test override, or FullLanguage by default.
func langMode(opts testServerOptions) string {
	if opts.announceLanguageMode != "" {
		return opts.announceLanguageMode
	}
	return "FullLanguage"
}

// handleSession plays the role of the REPL bootstrap (psReplBootstrap in
// session.go): a ready handshake, then a framed canned response per request.
func (s *testServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request, opts testServerOptions) {
	defer func() { _ = ch.Close() }()

	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}

		var payload struct{ Command string }
		_ = ssh.Unmarshal(req.Payload, &payload)
		if opts.rejectExec {
			_ = req.Reply(false, nil)
			s.mu.Lock()
			s.command = payload.Command
			s.mu.Unlock()
			return
		}
		_ = req.Reply(true, nil)

		s.mu.Lock()
		s.command = payload.Command
		s.mu.Unlock()

		if opts.refusePwsh && strings.HasPrefix(payload.Command, "pwsh.exe") {
			return // no pwsh here: the client's handshake must fail over
		}

		if opts.oneShot {
			s.serveOneShot(ch, reqs, opts)
			return
		}

		// Each connection announces its own nonce, like the real bootstrap's
		// per-session $__wcMarker, and qualifies every end marker with it.
		var nb [8]byte
		if _, err := rand.Read(nb[:]); err != nil {
			copy(nb[:], "fallbacknonce12345")
		}
		nonce := fmt.Sprintf("%x", nb[:])

		// Answer later channel requests (the client's liveness probe) like
		// sshd does for unknown types: a failure reply, unless frozen.
		var frozen atomic.Bool
		go func() {
			for r := range reqs {
				if r.WantReply && !frozen.Load() {
					_ = r.Reply(false, nil)
				}
			}
		}()

		_, _ = fmt.Fprintf(ch, "%s%s%s\n", replLangPrefix, langMode(opts), replLangSuffix)
		_, _ = fmt.Fprintf(ch, "%s%s%s\n", replReadyPrefix, nonce, replReadySuffix)

		in := bufio.NewReader(ch)
		calls := 0
		for {
			scriptLine, err := in.ReadString('\n')
			if err != nil {
				break // client closed stdin: clean REPL shutdown
			}
			secretLine, err := in.ReadString('\n')
			if err != nil {
				break
			}
			calls++

			s.mu.Lock()
			s.requests = append(s.requests, testRequest{
				scriptB64: strings.TrimRight(scriptLine, "\r\n"),
				secretB64: strings.TrimRight(secretLine, "\r\n"),
			})
			s.active++
			if s.active > s.maxActive {
				s.maxActive = s.active
			}
			s.mu.Unlock()

			if opts.responseDelay > 0 {
				time.Sleep(opts.responseDelay)
			}

			s.mu.Lock()
			s.active--
			s.mu.Unlock()

			if opts.dropAfterCalls > 0 && calls > opts.dropAfterCalls {
				return // simulate a session that died mid-use
			}

			writeFramedLine(ch, opts.stdout)
			if opts.stderrBeforeEndMarker {
				// Real bootstrap ordering: the script's stderr is written
				// while it runs, before the stdout end marker.
				writeFramedLine(ch.Stderr(), opts.stderr)
			}
			if opts.bareMarkers {
				// Legacy framing without the nonce: the client must ignore
				// these lines as ordinary data (fail closed).
				_, _ = fmt.Fprintf(ch, "%s%d%s\n", replEndStdoutPrefix, opts.status, replEndStdoutSuffix)
			} else {
				_, _ = fmt.Fprintf(ch, "%s%s:%d%s\n", replEndStdoutPrefix, nonce, opts.status, replEndStdoutSuffix)
			}
			if !opts.stderrBeforeEndMarker {
				writeFramedLine(ch.Stderr(), opts.stderr)
			}
			if opts.bareMarkers {
				_, _ = fmt.Fprintf(ch.Stderr(), "##WINCLIENT-END##\n")
			} else {
				_, _ = fmt.Fprintf(ch.Stderr(), "%s%s%s\n", replEndStdoutPrefix, nonce, replEndStdoutSuffix)
			}

			if opts.dropIdleAfterCalls > 0 && calls == opts.dropIdleAfterCalls {
				return // idle death between calls: the next write fails
			}
			if opts.freezeAfterCalls > 0 && calls == opts.freezeAfterCalls {
				frozen.Store(true)
				_, _ = io.Copy(io.Discard, in) // silent until the client closes
				return
			}
		}

		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		return
	}
}

// serveOneShot plays the role of the one-shot bootstrap
// (oneShotBootstrap in client.go): it reads base64 script lines
// (<= oneShotScriptLineSize chars each) in a loop until the empty-line
// terminator, then the raw stdin remainder, serves the canned response
// once, and exits with the canned status. EOF before the terminator
// records no request and serves nothing, mirroring the bootstrap's
// throw-on-null guard (a truncated script must never execute). With
// oneShotEmitEOFSentinel set it also writes the EOF-confirmation
// sentinel to stderr at the simulated post-ReadToEnd point (right after
// the remainder ReadAll returns). It simulates no marker files — the
// marker variant's file writes (including the after-decode phase) have
// no mirror equivalent and are pinned at source-shape level only.
func (s *testServer) serveOneShot(ch ssh.Channel, reqs <-chan *ssh.Request, opts testServerOptions) {
	if opts.oneShotExitEarly {
		// Remote died before consuming stdin: exit 0 without reading a
		// byte (handleSession's deferred channel close follows).
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(opts.status)}))
		return
	}
	in := bufio.NewReader(ch)
	var scriptB64 strings.Builder
	for {
		scriptLine, err := in.ReadString('\n')
		if err != nil {
			// EOF before the empty-line terminator: the real
			// bootstrap throws here and never executes, so the
			// mirror records nothing and serves nothing.
			return
		}
		trimmed := strings.TrimRight(scriptLine, "\r\n")
		if trimmed == "" {
			break
		}
		scriptB64.WriteString(trimmed)
	}
	remainder, _ := io.ReadAll(in)

	if opts.oneShotEmitEOFSentinel {
		// Simulated post-ReadToEnd point: the real bootstraps emit
		// the sentinel here (after ReadToEnd returns, before
		// ScriptBlock::Create) on stderr — never on stdout.
		_, _ = fmt.Fprintf(ch.Stderr(), "%s\n", oneShotEOFSentinel)
	}

	s.mu.Lock()
	s.requests = append(s.requests, testRequest{
		scriptB64: scriptB64.String(),
		secretB64: string(remainder),
	})
	s.active++
	if s.active > s.maxActive {
		s.maxActive = s.active
	}
	s.mu.Unlock()

	if opts.responseDelay > 0 {
		time.Sleep(opts.responseDelay)
	}

	s.mu.Lock()
	s.active--
	s.mu.Unlock()

	if opts.oneShotHangUntilClose && s.oneShotShouldHang(opts.oneShotHangFirstSessions) {
		// Emit the startup prologue, then stay silent until the client
		// tears the channel down (request stream ends): the wedged remote
		// a watchdog abort must cut, without a fixed sleep the test
		// cleanup would have to wait out.
		if opts.oneShotHangPrefix != "" {
			_, _ = fmt.Fprintf(ch.Stderr(), "%s", opts.oneShotHangPrefix)
		}
		if opts.oneShotHangStdoutPrefix != "" {
			_, _ = fmt.Fprintf(ch, "%s", opts.oneShotHangStdoutPrefix)
		}
		for range reqs {
		}
		return
	}

	if opts.oneShotHang {
		// Never answer: the client's session.Close cannot make this
		// return, which is exactly the wedged-server case. Sleep past
		// any test deadline so a missing grace period fails the test
		// as a hang; then exit without responding (the channel is long
		// dead and every write below would fail silently).
		time.Sleep(30 * time.Second)
		return
	}

	if opts.oneShotStreamDelay > 0 {
		for _, line := range strings.Split(opts.stdout, "\n") {
			time.Sleep(opts.oneShotStreamDelay)
			_, _ = fmt.Fprintf(ch, "%s\n", line)
		}
	} else {
		writeFramedLine(ch, opts.stdout)
	}
	writeFramedLine(ch.Stderr(), opts.stderr)
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(opts.status)}))
}

// writeFramedLine writes s to w followed by a newline, unless s is empty (in
// which case nothing is written — an empty canned stdout/stderr means "no
// output", not a blank line).
func writeFramedLine(w interface{ Write([]byte) (int, error) }, s string) {
	if s == "" {
		return
	}
	_, _ = w.Write([]byte(s))
	if !strings.HasSuffix(s, "\n") {
		_, _ = w.Write([]byte("\n"))
	}
}

// Command returns the command line the client asked the server to run.
func (s *testServer) Command() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.command
}

// Requests returns every REPL request the server decoded, across every
// connection, in order.
func (s *testServer) Requests() []testRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]testRequest(nil), s.requests...)
}

// Connections returns how many separate SSH connections the client made.
// Session reuse means repeated calls keep this at 1.
func (s *testServer) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connections
}

// MaxActive returns the high-water mark of requests served concurrently
// across every connection — the number of pooled sessions in use at the
// busiest instant (issue #180).
func (s *testServer) MaxActive() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxActive
}

// AuthAttempts returns the authentication methods the client offered, in order.
func (s *testServer) AuthAttempts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.authAttempts...)
}

// AuthorizedKeyLine renders the server's host key in authorized_keys form,
// ready for the provider's host_key attribute.
func (s *testServer) AuthorizedKeyLine() string {
	return string(ssh.MarshalAuthorizedKey(s.HostKey))
}

// AuthorizedKeyLineFor renders an arbitrary host key in authorized_keys
// form, for pinning a non-primary key of a multi-key server.
func (s *testServer) AuthorizedKeyLineFor(key ssh.PublicKey) string {
	return string(ssh.MarshalAuthorizedKey(key))
}

// HostKeyByType returns the server's first host key of the given type,
// failing the test when the server offers none.
func (s *testServer) HostKeyByType(t *testing.T, typ string) ssh.PublicKey {
	t.Helper()
	for _, key := range s.HostKeys {
		if key.Type() == typ {
			return key
		}
	}
	t.Fatalf("server offers no %s host key (has %v)", typ, hostKeyTypes(s.HostKeys))
	return nil
}

func hostKeyTypes(keys []ssh.PublicKey) []string {
	types := make([]string, 0, len(keys))
	for _, key := range keys {
		types = append(types, key.Type())
	}
	return types
}

// testMultiHostSigners builds ECDSA (P-256), ed25519 and RSA host signers:
// the multi-key shape Windows OpenSSH servers present in the wild, where an
// unrestricted handshake prefers ECDSA first and a pinned ed25519 or RSA key
// would otherwise never be offered (issue #393).
func testMultiHostSigners(t *testing.T) []ssh.Signer {
	t.Helper()

	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa host key: %v", err)
	}
	ecdsaSigner, err := ssh.NewSignerFromKey(ecdsaPriv)
	if err != nil {
		t.Fatalf("ecdsa host signer: %v", err)
	}

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 host key: %v", err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatalf("ed25519 host signer: %v", err)
	}

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa host key: %v", err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatalf("rsa host signer: %v", err)
	}

	return []ssh.Signer{ecdsaSigner, edSigner, rsaSigner}
}

// newClientKeypair returns a PEM private key and its ssh.PublicKey.
func newClientKeypair(t *testing.T) (pemBytes []byte, pub ssh.PublicKey, priv ed25519.PrivateKey) {
	t.Helper()
	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(&privEd, "")
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pubEd)
	if err != nil {
		t.Fatalf("client public key: %v", err)
	}
	return pem.EncodeToMemory(block), sshPub, privEd
}
