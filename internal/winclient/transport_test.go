package winclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflogtest"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Transport-level tests: a real SSH handshake against the in-process server in
// sshtest_test.go. Unlike the tests in auth_test.go, which check how a
// configuration is turned into callbacks, these prove that the resulting
// client actually connects — or actually refuses to — and, since #81, that
// it correctly drives the persistent PowerShell REPL protocol.

const testTimeout = 10 * time.Second

// newTestClient builds a Client and registers its persistent session (if any
// gets established) to be closed at test end. Without this, a session left
// open forever blocks the in-process test server's per-connection goroutine
// on its next read, which in turn hangs startTestServer's cleanup.
func newTransportTestClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// knownHostsFile writes a known_hosts entry for addr and returns its path.
func knownHostsFile(t *testing.T, addr string, key ssh.PublicKey) string {
	t.Helper()
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, key)
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	return path
}

// mustRun runs script and trims the single trailing newline the REPL framing
// requires between real output and its end-of-response marker (real scripts
// already end their JSON envelope with WriteLine's own "\n"; canned test
// fixtures below deliberately don't include one, so this normalises both).
func mustRun(t *testing.T, c *Client, script string) (string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	stdout, stderr, err := c.RunPowerShell(ctx, script)
	if err != nil {
		t.Fatalf("RunPowerShell: %v (stderr=%q)", err, stderr)
	}
	return strings.TrimSuffix(stdout, "\n"), strings.TrimSuffix(stderr, "\n")
}

// A full round trip over public-key auth with the host key pinned: the case
// the provider should be steering everyone towards.
func TestTransportPublicKeyAuthWithPinnedHostKey(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: `{"ok":true}`})

	c := newTransportTestClient(t, Config{
		Host:       "127.0.0.1",
		Port:       srv.Port,
		Username:   "tester",
		PrivateKey: string(keyPEM),
		HostKey:    srv.AuthorizedKeyLine(),
		Timeout:    testTimeout,
	})

	stdout, _ := mustRun(t, c, "Get-Thing")
	if stdout != `{"ok":true}` {
		t.Errorf("stdout = %q", stdout)
	}
	if got := srv.AuthAttempts(); len(got) == 0 || got[len(got)-1] != "publickey" {
		t.Errorf("expected publickey to be the accepted method, attempts: %v", got)
	}
}

// The command line must stay the fixed REPL bootstrap and the real script
// must arrive on stdin as UTF-16LE base64, one request per call.
func TestTransportBootstrapPutsScriptOnStdin(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	// Non-ASCII on purpose: UTF-16LE fidelity is the reason for this encoding.
	script := "Write-Output 'héllo ✓'"
	mustRun(t, c, script)

	if cmd := srv.Command(); cmd != replBootstrapCommand() {
		t.Errorf("command line drifted from the fixed REPL bootstrap:\n got %q\nwant %q", cmd, replBootstrapCommand())
	}
	if len(srv.Command()) >= 4096 {
		t.Errorf("bootstrap command is %d chars; it must stay constant and well under Windows' ~8191-char limit", len(srv.Command()))
	}
	if strings.Contains(srv.Command(), "héllo") {
		t.Error("script body must not appear on the command line")
	}

	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 REPL request, got %d", len(reqs))
	}
	if got := decodePowerShell(t, reqs[0].scriptB64); got != script {
		t.Errorf("script decoded from stdin = %q, want %q", got, script)
	}
}

// Secrets passed via RunPowerShellWithInput must travel on stdin, base64
// encoded, never on the command line where they could be captured by
// session logging.
func TestTransportSecretStaysOffCommandLine(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	const secret = "correct-horse-battery-staple"
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if _, _, err := c.RunPowerShellWithInput(ctx, "Set-Password", secret); err != nil {
		t.Fatalf("RunPowerShellWithInput: %v", err)
	}

	if strings.Contains(srv.Command(), secret) {
		t.Error("secret leaked onto the command line")
	}
	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 REPL request, got %d", len(reqs))
	}
	gotSecret, err := decodeReplSecretForTest(reqs[0].secretB64)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	if gotSecret != secret {
		t.Errorf("secret = %q, want %q", gotSecret, secret)
	}
}

func TestTransportPasswordAuth(t *testing.T) {
	noAgent(t)
	srv := startTestServer(t, testServerOptions{password: "s3cr3t", stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		Password: "s3cr3t", HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestTransportAgentAuth(t *testing.T) {
	_, pub, priv := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	// A keyring served over a unix socket: a real agent protocol exchange,
	// with no ssh-agent binary and no key on disk. Keep the socket path short,
	// since sun_path is capped around 104 bytes (t.TempDir stays well under).
	dir := t.TempDir()

	sockPath := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: &priv}); err != nil {
		t.Fatalf("add key to keyring: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(keyring, conn) }()
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", sockPath)

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Errorf("stdout = %q", stdout)
	}
}

// The ssh-agent socket is owned by the Client: it stays open across
// handshakes and is closed exactly once by Close (issue #356). The fake
// agent below mirrors TestTransportAgentAuth: a keyring served over a unix
// socket, so the handshake is a real agent protocol exchange.
func TestTransportAgentConnClosedOnClientClose(t *testing.T) {
	t.Run("agent socket closed on Close", func(t *testing.T) {
		_, pub, priv := newClientKeypair(t)
		srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

		// Keep the socket path short: sun_path is capped around 104 bytes.
		sockPath := filepath.Join(t.TempDir(), "s")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Skipf("unix sockets unavailable: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		keyring := agent.NewKeyring()
		if err := keyring.Add(agent.AddedKey{PrivateKey: &priv}); err != nil {
			t.Fatalf("add key to keyring: %v", err)
		}
		// agentDone reports when each server-side agent connection ends:
		// Client.Close must EOF the one the client holds.
		agentDone := make(chan error, 16)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { agentDone <- agent.ServeAgent(keyring, conn) }()
			}
		}()

		t.Setenv("SSH_AUTH_SOCK", sockPath)

		c, err := New(Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if c.agentGuard == nil {
			t.Fatal("New with an agent should hold the agent socket")
		}

		// The handshake uses the agent; the socket must survive it for the
		// next dial/retry instead of being closed per connection.
		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		if stdout, _, err := c.RunPowerShell(ctx, "Get-Thing"); err != nil {
			t.Fatalf("RunPowerShell: %v", err)
		} else if strings.TrimSuffix(stdout, "\n") != "ok" {
			t.Fatalf("stdout = %q, want %q", stdout, "ok")
		}
		if c.agentGuard == nil {
			t.Fatal("agent socket must stay open across handshakes")
		}

		if err := c.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if c.agentGuard != nil {
			t.Error("agent socket reference must be cleared after Close")
		}
		select {
		case <-agentDone:
			// The server side observed EOF: the socket is really closed.
		case <-time.After(5 * time.Second):
			t.Error("agent server did not observe EOF within 5s of Client.Close")
		}
		if err := c.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})

	// Without an agent there is no socket to close: Close stays a no-op
	// and stays idempotent.
	t.Run("no agent Close is noop and idempotent", func(t *testing.T) {
		noAgent(t)
		keyPEM, pub, _ := newClientKeypair(t)
		srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

		c, err := New(Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if c.agentGuard != nil {
			t.Fatal("agent socket should be nil without an agent")
		}
		if err := c.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if err := c.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})
}

// The security-critical path: an impostor presenting a different host key must
// not be reachable, even though the credentials themselves are valid.
func TestTransportRejectsWrongPinnedHostKey(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	impostor, err := ssh.NewPublicKey(otherPub)
	if err != nil {
		t.Fatalf("wrap key: %v", err)
	}

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM),
		HostKey:    string(ssh.MarshalAuthorizedKey(impostor)),
		Timeout:    testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if _, _, err := c.RunPowerShell(ctx, "Get-Thing"); err == nil {
		t.Fatal("connection succeeded despite a host key that does not match the pin")
	}
}

func TestTransportKnownHosts(t *testing.T) {
	keyPEM, pub, _ := newClientKeypair(t)

	t.Run("listed host is accepted", func(t *testing.T) {
		noAgent(t)
		srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})
		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey:     string(keyPEM),
			KnownHostsPath: knownHostsFile(t, srv.Addr, srv.HostKey),
			Timeout:        testTimeout,
		})
		if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
			t.Errorf("stdout = %q", stdout)
		}
	})

	t.Run("changed key is reported as possible MITM", func(t *testing.T) {
		noAgent(t)
		srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

		// Same address, a key we never met: exactly the rebuilt-host or
		// interception scenario.
		staleKeyPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		stale, err := ssh.NewPublicKey(staleKeyPub)
		if err != nil {
			t.Fatalf("wrap key: %v", err)
		}

		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey:     string(keyPEM),
			KnownHostsPath: knownHostsFile(t, srv.Addr, stale),
			Timeout:        testTimeout,
		})

		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		_, _, err = c.RunPowerShell(ctx, "Get-Thing")
		if err == nil {
			t.Fatal("a changed host key must abort the connection")
		}
		if !strings.Contains(err.Error(), "MISMATCH") {
			t.Errorf("error should flag the mismatch loudly, got: %v", err)
		}
	})

	t.Run("unlisted host is refused with guidance", func(t *testing.T) {
		noAgent(t)
		srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

		empty := filepath.Join(t.TempDir(), "known_hosts")
		if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
			t.Fatalf("write known_hosts: %v", err)
		}

		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), KnownHostsPath: empty, Timeout: testTimeout,
		})

		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		_, _, err := c.RunPowerShell(ctx, "Get-Thing")
		if err == nil {
			t.Fatal("an unlisted host must be refused")
		}
		if strings.Contains(err.Error(), "MISMATCH") {
			t.Errorf("unknown host must not be reported as a mismatch: %v", err)
		}
		if !strings.Contains(err.Error(), "ssh-keyscan") {
			t.Errorf("error should say how to add the host, got: %v", err)
		}
	})
}

// The opt-out must genuinely connect, otherwise operators cannot fall back.
func TestTransportInsecureOptOutConnects(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), InsecureIgnoreHostKey: BoolPtr(true), Timeout: testTimeout,
	})
	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestTransportPassphraseProtectedKey(t *testing.T) {
	noAgent(t)
	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(&privEd, "", []byte("hunter2"))
	if err != nil {
		t.Fatalf("marshal encrypted key: %v", err)
	}
	pub, err := ssh.NewPublicKey(pubEd)
	if err != nil {
		t.Fatalf("wrap key: %v", err)
	}
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey:           string(pem.EncodeToMemory(block)),
		PrivateKeyPassphrase: "hunter2",
		HostKey:              srv.AuthorizedKeyLine(),
		Timeout:              testTimeout,
	})
	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Errorf("stdout = %q", stdout)
	}
}

// A key the server does not know must fail, rather than silently falling
// through to some other identity.
func TestTransportUnauthorizedKeyIsRejected(t *testing.T) {
	noAgent(t)
	_, serverKnownPub, _ := newClientKeypair(t)
	otherPEM, _, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: serverKnownPub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(otherPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if _, _, err := c.RunPowerShell(ctx, "Get-Thing"); err == nil {
		t.Fatal("an unauthorized key must not authenticate")
	}
}

// With both a key and a password configured, a server that refuses the key
// must still be reachable via the password.
func TestTransportFallsBackFromKeyToPassword(t *testing.T) {
	noAgent(t)
	otherPEM, _, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{password: "s3cr3t", stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(otherPEM), Password: "s3cr3t",
		HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Errorf("stdout = %q", stdout)
	}
}

// An uncaught PowerShell error is reported through the REPL's in-band status
// marker (there is no longer a process exit code to read, since the
// persistent session keeps running).
func TestTransportScriptErrorIsReported(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub,
		stderr:        "boom",
		status:        1,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	_, stderr, err := c.RunPowerShell(ctx, "Get-Thing")
	if err == nil {
		t.Fatal("an uncaught script error must surface as an error")
	}
	if strings.TrimSuffix(stderr, "\n") != "boom" {
		t.Errorf("stderr = %q, want %q", stderr, "boom")
	}
}

// An uncaught script error on a healthy session is deterministic: the client
// must report it once, on the existing session, rather than tearing the
// session down, redialling and executing the same failing script a second
// time (issue #124).
func TestTransportScriptErrorIsNotRetried(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub,
		stderr:        "boom",
		status:        1,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	_, stderr, err := c.RunPowerShell(ctx, "Get-Thing")
	if err == nil {
		t.Fatal("an uncaught script error must surface as an error")
	}
	if strings.TrimSuffix(stderr, "\n") != "boom" {
		t.Errorf("stderr = %q, want %q", stderr, "boom")
	}
	if got := len(srv.Requests()); got != 1 {
		t.Errorf("requests = %d, want 1 (a failing script must run exactly once)", got)
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("connections = %d, want 1 (a script error must not trigger a redial)", got)
	}
}

// Session reuse (#81): two calls in a row must not open a second SSH
// connection, and must both be served by the same REPL loop.
func TestTransportReusesSessionAcrossCalls(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	mustRun(t, c, "Get-Thing")
	mustRun(t, c, "Get-OtherThing")

	if got := srv.Connections(); got != 1 {
		t.Errorf("connections = %d, want 1 (session should be reused)", got)
	}
	if got := len(srv.Requests()); got != 2 {
		t.Errorf("requests = %d, want 2", got)
	}
}

// Concurrent callers with MaxSessions 1 are serialised onto the single
// persistent session rather than corrupting each other's request/response
// framing (acceptance criterion 2 of issue #180: max_sessions = 1 reproduces
// the pre-pool behaviour).
func TestTransportConcurrentCallsAreSerialised(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		MaxSessions: 1,
	})

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
			defer cancel()
			stdout, _, err := c.RunPowerShell(ctx, "Get-Thing")
			if err != nil {
				errs <- err
				return
			}
			if strings.TrimSuffix(stdout, "\n") != "ok" {
				errs <- errors.New("stdout = " + stdout)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent RunPowerShell: %v", err)
	}

	if got := srv.Connections(); got != 1 {
		t.Errorf("connections = %d, want 1 (session should be reused under concurrency)", got)
	}
	if got := len(srv.Requests()); got != n {
		t.Errorf("requests = %d, want %d", got, n)
	}
}

// A session that dies while idle between calls (dropped connection, crashed
// remote process, idle timeout) must be transparently re-established rather
// than permanently failing every subsequent call. Only this case is safe to
// retry: the next request never reached the REPL, so replaying it cannot
// double-execute a script (#171).
func TestTransportRecoversFromDroppedSession(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey:      pub,
		stdout:             "ok",
		dropIdleAfterCalls: 1, // close the session while idle after request 1
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Fatalf("first call: stdout = %q", stdout)
	}
	// The server closed the session while idle after request 1. This
	// second call must transparently reconnect and succeed rather than
	// surfacing the dropped session as an error.
	if stdout, _ := mustRun(t, c, "Get-OtherThing"); stdout != "ok" {
		t.Fatalf("second call: stdout = %q", stdout)
	}

	if got := srv.Connections(); got != 2 {
		t.Errorf("connections = %d, want 2 (one reconnect after the drop)", got)
	}
}

// A parked session whose peer went silent (half-open connection, no FIN)
// must be detected by the borrow-time liveness probe within its deadline,
// replaced by a fresh session before any byte of the request is written,
// instead of blocking until the operation timeout (#342).
func TestTransportProbeDetectsSilentParkedSession(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey:    pub,
		stdout:           "ok",
		freezeAfterCalls: 1, // the parked session goes silent after request 1
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.probeTimeout = 200 * time.Millisecond

	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Fatalf("first call: stdout = %q", stdout)
	}
	start := time.Now()
	if stdout, _ := mustRun(t, c, "Get-OtherThing"); stdout != "ok" {
		t.Fatalf("second call: stdout = %q", stdout)
	}
	if elapsed := time.Since(start); elapsed > testTimeout/2 {
		t.Errorf("second call took %s: the probe should fail fast, not wait for the operation timeout", elapsed)
	}

	if got := srv.Connections(); got != 2 {
		t.Errorf("connections = %d, want 2 (one reconnect after the failed probe)", got)
	}
	if got := len(srv.Requests()); got != 2 {
		t.Errorf("requests = %d, want 2 (nothing written to the silent session)", got)
	}
}

// dropAfterCalls: 1 records the doomed request server-side, then drops the
// channel without responding — exactly the "write OK, response lost" case.
// The client must return an error, open no new connection for a retry, and
// leave the request recorded exactly once.
func TestTransportMidResponseDropIsNotRetried(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey:  pub,
		stdout:         "ok",
		dropAfterCalls: 1, // the second request is recorded, then never answered
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Fatalf("first call: stdout = %q", stdout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if _, _, err := c.RunPowerShell(ctx, "Get-OtherThing"); err == nil {
		t.Fatal("expected an error when the response is lost mid-request")
	} else if strings.Contains(err.Error(), "could not be re-established") {
		t.Errorf("mid-response drop must not attempt a redial, got: %v", err)
	}

	if got := len(srv.Requests()); got != 2 {
		t.Errorf("requests = %d, want 2 (first ok + doomed second, no replay)", got)
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("connections = %d, want 1 (no redial after a sent request)", got)
	}

	// The dead session was torn down: the next call with a live context
	// establishes a fresh session and succeeds.
	if stdout, _ := mustRun(t, c, "Get-Again"); stdout != "ok" {
		t.Fatalf("third call: stdout = %q, want %q", stdout, "ok")
	}
}

// A cancelled/expired context mid-request is returned directly (matching
// context.Canceled/DeadlineExceeded) without redialing with the already-done
// context (#171). Exactly one connection is opened.
func TestTransportCancelledCtxDoesNotRedial(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Fatalf("first call: stdout = %q", stdout)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := c.RunPowerShell(cancelled, "Get-OtherThing"); err == nil {
		t.Fatal("expected an error with an already-cancelled context")
	} else if !errors.Is(err, context.Canceled) {
		t.Errorf("expected a context.Canceled error, got: %v", err)
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("connections = %d, want 1 (cancelled call must not redial)", got)
	}
}

// x/crypto/ssh's Session.StderrPipe documents a fixed buffer shared between
// stdout and stderr: if one stream isn't serviced while the other fills it,
// the remote command blocks. A "cold" CIM/CDXML module (NetSecurity,
// LocalAccounts) can write enough combined output to hit exactly that before
// its own end marker. This reproduces it directly: a canned response large
// enough to exceed the shared buffer must still come back inside the test
// timeout, proving readReplResponse drains both streams concurrently rather
// than stdout-then-stderr.
func TestTransportDrainsLargeStderrWithoutDeadlock(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	large := strings.Repeat("x", 3*1024*1024) // exceeds x/crypto/ssh's shared stdout/stderr buffer
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", stderr: large})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	stdout, stderr := mustRun(t, c, "Get-Thing")
	if stdout != "ok" {
		t.Errorf("stdout = %q, want %q", stdout, "ok")
	}
	if stderr != large {
		t.Errorf("stderr length = %d, want %d", len(stderr), len(large))
	}
}

// The real bootstrap writes the script's stderr while the script runs,
// BEFORE the stdout end marker — unlike the canned server default, which
// writes stderr after it. A "cold" CIM/CDXML import (NetSecurity,
// LocalAccounts) emits megabytes of chatter in that window; if the client
// does not drain stderr concurrently with waiting for the stdout end
// marker, the remote blocks on a full flow-control window and the call
// hangs. This covers that exact ordering.
func TestTransportDrainsLargeStderrBeforeEndMarkerWithoutDeadlock(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	large := strings.Repeat("y", 3*1024*1024)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", stderr: large, stderrBeforeEndMarker: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	stdout, stderr := mustRun(t, c, "Get-Thing")
	if stdout != "ok" {
		t.Errorf("stdout = %q, want %q", stdout, "ok")
	}
	if stderr != large {
		t.Errorf("stderr length = %d, want %d", len(stderr), len(large))
	}
}

// Redirected PowerShell streams may emit output without a trailing newline
// (e.g. a CLIXML warning blob), gluing the end marker to that output on the
// same line. The reader must still recognise the marker as a suffix;
// requiring a whole-line match hangs forever on a persistent session.
// Reproduces the testacc-windows hang on PR #89 (firewall/scheduling/
// storage shards): the script completed, but the stderr drain never saw its
// end marker.
func TestReadReplResponseGluedMarkers(t *testing.T) {
	const nonce = "0123456789abcdef"
	stdout := bufio.NewReader(strings.NewReader(
		"{\"ok\":true}\npartial-output" + replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\n"))
	stderr := bufio.NewReader(strings.NewReader(
		"#< CLIXML\n<Objs><S S=\"warning\">chatter</S>c" + replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n"))

	out, errOut, status, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 0 {
		t.Errorf("status = %d, want 0", status)
	}
	if want := "{\"ok\":true}\npartial-output"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if want := "#< CLIXML\n<Objs><S S=\"warning\">chatter</S>c"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
}

// A clean marker on its own line keeps working exactly as before (no output
// glued to it contributes nothing).
func TestReadReplResponseCleanMarkers(t *testing.T) {
	const nonce = "0123456789abcdef"
	stdout := bufio.NewReader(strings.NewReader(
		"{\"ok\":true}\n" + replEndStdoutPrefix + nonce + ":3" + replEndStdoutSuffix + "\n"))
	stderr := bufio.NewReader(strings.NewReader(
		"warning line\n" + replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n"))

	out, errOut, status, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 3 {
		t.Errorf("status = %d, want 3", status)
	}
	if out != "{\"ok\":true}\n" {
		t.Errorf("stdout = %q", out)
	}
	if errOut != "warning line\n" {
		t.Errorf("stderr = %q", errOut)
	}
}

// Bare legacy markers and foreign nonces never terminate the response: they
// pass through as ordinary script output, and only the session's own nonce
// ends the call (fail closed, issue #345).
func TestReadReplResponseIgnoresBareAndForeignNonceMarkers(t *testing.T) {
	const nonce = "0123456789abcdef"
	stdout := bufio.NewReader(strings.NewReader(
		"output line\n" +
			"##WINCLIENT-END:0##\n" +
			"##WINCLIENT-END:foreignnonce:0##\n" +
			"more output" + replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\n"))
	stderr := bufio.NewReader(strings.NewReader(
		"warning line\n" +
			"##WINCLIENT-END##\n" +
			"##WINCLIENT-END:othernonce##\n" +
			"more chatter" + replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n"))

	out, errOut, status, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 0 {
		t.Errorf("status = %d, want 0", status)
	}
	if want := "output line\n##WINCLIENT-END:0##\n##WINCLIENT-END:foreignnonce:0##\nmore output"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if want := "warning line\n##WINCLIENT-END##\n##WINCLIENT-END:othernonce##\nmore chatter"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
}

// A bare legacy marker inside one call's output must not desynchronise the
// next call: it passes through as data, and the following response still
// frames exactly (issue #345).
func TestReadReplResponseBareMarkerDoesNotDesyncNextCall(t *testing.T) {
	const nonce = "0123456789abcdef"
	stdoutText := "first\n##WINCLIENT-END:0##\n" +
		replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\n" +
		"second\n" +
		replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\n"
	stderrText := "e1\n" +
		replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n" +
		"e2\n" +
		replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n"
	stdout := bufio.NewReader(strings.NewReader(stdoutText))
	stderr := bufio.NewReader(strings.NewReader(stderrText))

	out1, err1, _, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("first readReplResponse: %v", err)
	}
	if want := "first\n##WINCLIENT-END:0##\n"; out1 != want {
		t.Errorf("first stdout = %q, want %q", out1, want)
	}
	if err1 != "e1\n" {
		t.Errorf("first stderr = %q, want %q", err1, "e1\n")
	}

	out2, err2, _, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("second readReplResponse: %v", err)
	}
	if out2 != "second\n" {
		t.Errorf("second stdout = %q, want %q", out2, "second\n")
	}
	if err2 != "e2\n" {
		t.Errorf("second stderr = %q, want %q", err2, "e2\n")
	}
}

// BOM defense for #102: a BOM-emitting encoder prefixes the handshake line
// with U+FEFF; readReplReady must still recognise the marker.
func TestReadReplReadyStripsBOM(t *testing.T) {
	const marker = "0123456789abcdef0123456789abcdef"
	stdout := bufio.NewReader(strings.NewReader(
		"\uFEFF" + replLangPrefix + "FullLanguage" + replLangSuffix + "\n" +
			replReadyPrefix + marker + replReadySuffix + "\n"))
	if got, err := readReplReady(stdout); err != nil {
		t.Fatalf("readReplReady with BOM: %v", err)
	} else if got != marker {
		t.Errorf("readReplReady with BOM = %q, want %q", got, marker)
	}
}

// countingInfiniteReader serves byte b forever (no newline, no EOF) and
// counts every byte its consumer pulled, so a bounded reader can be proved
// to fail promptly by consumption rather than by wall-clock (#662).
type countingInfiniteReader struct {
	b byte
	n int64
}

func (r *countingInfiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	r.n += int64(len(p))
	return len(p), nil
}

// prefixThenInfiniteReader serves prefix once and then byte b forever,
// counting every byte pulled (prefix bytes included).
type prefixThenInfiniteReader struct {
	prefix []byte
	b      byte
	off    int
	n      int64
}

func (r *prefixThenInfiniteReader) Read(p []byte) (int, error) {
	if r.off < len(r.prefix) {
		copied := copy(p, r.prefix[r.off:])
		r.off += copied
		r.n += int64(copied)
		return copied, nil
	}
	for i := range p {
		p[i] = r.b
	}
	r.n += int64(len(p))
	return len(p), nil
}

// #662: a newline-free flood on the first handshake line must fail promptly
// with a replHandshakeError naming only the cap, after consuming at most
// cap + one reader buffer — never the infinite stream.
func TestReadReplReadyFloodedFirstLine(t *testing.T) {
	src := &countingInfiniteReader{b: 'A'}
	stdout := bufio.NewReader(src)
	_, err := readReplReady(stdout)
	if err == nil {
		t.Fatal("flooded first handshake line must fail")
	}
	var hsErr *replHandshakeError
	if !errors.As(err, &hsErr) {
		t.Fatalf("flooded first line: expected *replHandshakeError, got %T: %v", err, err)
	}
	if want := fmt.Sprintf("%d", replHandshakeMaxLineBytes); !strings.Contains(err.Error(), want) {
		t.Errorf("handshake overflow error must name the %s-byte cap, got: %v", want, err)
	}
	if strings.Contains(err.Error(), strings.Repeat("A", 100)) {
		t.Errorf("handshake overflow error must not contain line content, got: %v", err)
	}
	// bufio.Reader's default buffer is 4096; allow one buffer of read-ahead.
	if limit := int64(replHandshakeMaxLineBytes) + 4096; src.n > limit {
		t.Errorf("consumed %d bytes from an infinite stream, want <= %d (cap + one buffer)", src.n, limit)
	}
	if src.n == 0 {
		t.Error("counting reader was never read")
	}
}

// #662: the same bound applies to the second handshake line, after a valid
// language line.
func TestReadReplReadyFloodedSecondLine(t *testing.T) {
	prefix := replLangPrefix + "FullLanguage" + replLangSuffix + "\n"
	src := &prefixThenInfiniteReader{prefix: []byte(prefix), b: 'A'}
	stdout := bufio.NewReader(src)
	_, err := readReplReady(stdout)
	if err == nil {
		t.Fatal("flooded second handshake line must fail")
	}
	var hsErr *replHandshakeError
	if !errors.As(err, &hsErr) {
		t.Fatalf("flooded second line: expected *replHandshakeError, got %T: %v", err, err)
	}
	if want := fmt.Sprintf("%d", replHandshakeMaxLineBytes); !strings.Contains(err.Error(), want) {
		t.Errorf("handshake overflow error must name the %s-byte cap, got: %v", want, err)
	}
	if strings.Contains(err.Error(), strings.Repeat("A", 100)) {
		t.Errorf("handshake overflow error must not contain line content, got: %v", err)
	}
	if limit := int64(len(prefix)) + int64(replHandshakeMaxLineBytes) + 4096; src.n > limit {
		t.Errorf("consumed %d bytes, want <= %d (valid first line + cap + one buffer)", src.n, limit)
	}
}

// #662 boundary: exactly cap bytes pass, cap+1 fail; EOF without a newline
// returns the partial line with io.EOF exactly like ReadString.
func TestReadReplHandshakeLineBoundary(t *testing.T) {
	capBytes := replHandshakeMaxLineBytes
	atCap := bufio.NewReader(strings.NewReader(strings.Repeat("A", capBytes)))
	line, err := readReplHandshakeLine(atCap)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("line of exactly cap bytes at EOF: err = %v, want io.EOF (ReadString partial-line semantics)", err)
	}
	if len(line) != capBytes {
		t.Errorf("line of exactly cap bytes = %d bytes, want %d", len(line), capBytes)
	}

	overCap := bufio.NewReader(strings.NewReader(strings.Repeat("A", capBytes+1) + "\n"))
	line, err = readReplHandshakeLine(overCap)
	if err == nil {
		t.Fatal("line of cap+1 bytes must fail")
	}
	if line != "" {
		t.Errorf("overflow line = %d bytes, want empty (no content returned)", len(line))
	}
	if want := fmt.Sprintf("%d", capBytes); !strings.Contains(err.Error(), want) {
		t.Errorf("overflow error must name the %s-byte cap, got: %v", want, err)
	}
	if strings.Contains(err.Error(), strings.Repeat("A", 100)) {
		t.Errorf("overflow error must not contain line content, got: %v", err)
	}

	partial := bufio.NewReader(strings.NewReader("abc"))
	line, err = readReplHandshakeLine(partial)
	if line != "abc" {
		t.Errorf("EOF partial line = %q, want %q", line, "abc")
	}
	if !errors.Is(err, io.EOF) {
		t.Errorf("EOF partial line err = %v, want io.EOF", err)
	}

	newlineAtCap := bufio.NewReader(strings.NewReader(strings.Repeat("A", capBytes-1) + "\n"))
	line, err = readReplHandshakeLine(newlineAtCap)
	if err != nil {
		t.Fatalf("cap-1 bytes plus newline (= cap total): %v", err)
	}
	if len(line) != capBytes {
		t.Errorf("cap-1 plus newline = %d bytes, want %d", len(line), capBytes)
	}
}

// #662: a short ConstrainedLanguage line still fails closed with
// *replLanguageModeError, not a handshake overflow.
func TestReadReplReadyConstrainedLanguageShortLine(t *testing.T) {
	stdout := bufio.NewReader(strings.NewReader(
		replLangPrefix + "ConstrainedLanguage" + replLangSuffix + "\n" +
			replReadyPrefix + "0123456789abcdef0123456789abcdef" + replReadySuffix + "\n"))
	_, err := readReplReady(stdout)
	if err == nil {
		t.Fatal("ConstrainedLanguage handshake must fail")
	}
	var langErr *replLanguageModeError
	if !errors.As(err, &langErr) {
		t.Fatalf("short ConstrainedLanguage line: expected *replLanguageModeError, got %T: %v", err, err)
	}
	var hsErr *replHandshakeError
	if errors.As(err, &hsErr) {
		t.Errorf("short ConstrainedLanguage line must not be a handshake error: %v", err)
	}
	if langErr.mode != "ConstrainedLanguage" {
		t.Errorf("mode = %q, want ConstrainedLanguage", langErr.mode)
	}
}

// Constrained language mode fails closed: the fake REPL announces
// ConstrainedLanguage, so RunPowerShell must return the typed
// language-mode error without pinning one-shot and without a fallback
// connection. The one-shot transport requires FullLanguage too.
func TestTransportLanguageModeConstrainedFailsClosed(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey:        pub,
		stdout:               "ok",
		announceLanguageMode: "ConstrainedLanguage",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	_, _, err := c.RunPowerShell(ctx, "Get-Thing")
	if err == nil {
		t.Fatal("constrained language mode must fail")
	}
	var langErr *replLanguageModeError
	if !errors.As(err, &langErr) {
		t.Fatalf("expected *replLanguageModeError, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "ConstrainedLanguage") || !strings.Contains(err.Error(), "FullLanguage") {
		t.Errorf("language-mode error must name the mode and the FullLanguage requirement, got: %v", err)
	}
	if c.oneShot {
		t.Error("language-mode failure must not pin one-shot")
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("connections = %d, want 1 (no fallback connection)", got)
	}
	if got := len(srv.Requests()); got != 0 {
		t.Errorf("requests = %d, want 0 (no script must run)", got)
	}
}

// decodeReplSecretForTest decodes a REPL request's raw base64 secret field
// (see encodeReplSecret) back to plaintext for assertions.
func decodeReplSecretForTest(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// The persistent REPL must run under pwsh.exe, never powershell.exe 5.1:
// repeated stdin writes to a reused 5.1 session stall server-side in
// Win32-OpenSSH (see ADR-0010). Hosts without pwsh.exe never reach this
// command — Client.run falls back to the one-shot transport instead.
func TestReplBootstrapCommandUsesPwsh(t *testing.T) {
	cmd := replBootstrapCommand()
	if !strings.HasPrefix(cmd, "pwsh.exe ") {
		t.Errorf("REPL bootstrap must invoke pwsh.exe, got %q", cmd)
	}
	if strings.Contains(cmd, "powershell.exe") {
		t.Errorf("REPL bootstrap must not reference powershell.exe (5.1), got %q", cmd)
	}
}

// The one-shot fallback keeps the #39 guarantee too: fixed command line,
// script on stdin.
func TestOneShotCommandStaysSmallAndFixed(t *testing.T) {
	cmd := oneShotCommand()
	if strings.HasPrefix(cmd, "pwsh.exe ") {
		t.Errorf("one-shot fallback must use powershell.exe, got %q", cmd)
	}
	if len(cmd) >= 4096 {
		t.Fatalf("one-shot command unexpectedly long: %d chars", len(cmd))
	}
	if cmd2 := oneShotCommand(); cmd != cmd2 {
		t.Fatal("oneShotCommand is not deterministic")
	}
	large := strings.Repeat("Get-Service -Name 'svc';", 4000)
	if strings.Contains(cmd, encodePowerShell(large)) {
		t.Fatal("one-shot command must not contain any script payload")
	}
}

// simulateOneShotBootstrapFraming mirrors the one-shot bootstrap's
// framing loop in Go: ReadLine-accumulate until the empty-line
// terminator, then the remainder is what ReadToEnd returns. terminated
// is false when EOF is reached before any empty line (the bootstrap
// throws there — see TestOneShotBootstrapEOFBeforeTerminatorThrows);
// b64/remainder are then meaningless. Lines are split on "\n" only,
// matching composeOneShotStdin's framing (PowerShell ReadLine also
// strips "\r", which never occurs in base64 or the terminator).
func simulateOneShotBootstrapFraming(raw string) (b64 string, remainder string, terminated bool) {
	var sb strings.Builder
	rest := raw
	for {
		if rest == "" {
			return sb.String(), "", false
		}
		line, next, found := strings.Cut(rest, "\n")
		if !found {
			// Unterminated final line: ReadLine would return it,
			// then the next ReadLine is null (EOF) — still no
			// terminator, so the bootstrap throws either way.
			return sb.String(), "", false
		}
		if line == "" {
			return sb.String(), next, true
		}
		sb.WriteString(line)
		rest = next
	}
}

// One-shot stdin layout (F06 attempt 3 framing): base64 script lines of
// at most oneShotScriptLineSize chars, an empty-line terminator, then
// the raw secret remainder the script reads back via [Console]::In.
func TestComposeOneShotStdinLayout(t *testing.T) {
	script := "Write-Output 'héllo ✓'"
	secret := "s3cr3t-pÄss"
	raw := composeOneShotStdin(script, secret)
	b64, remainder, terminated := simulateOneShotBootstrapFraming(raw)
	if !terminated {
		t.Fatalf("framed stdin has no empty-line terminator: %q", raw)
	}
	if got := decodePowerShell(t, b64); got != script {
		t.Errorf("concatenated framed lines decode to %q, want %q", got, script)
	}
	if remainder != secret {
		t.Errorf("remainder = %q, want %q", remainder, secret)
	}
}

// Framing roundtrip at representative sizes (F06 attempt 3, #615): for
// every case the composed stdin must (a) split the base64 into lines of
// at most oneShotScriptLineSize chars, (b) carry the empty-line
// terminator, (c) concatenate back to exactly encodePowerShell(script)
// — byte-identical to the pre-framing single-line payload's base64 —
// and decode to the exact script, and (d) leave the secret remainder
// byte-identical after the terminator, including empty secrets and
// secrets starting with a newline. The exactly-6144 case pins the
// boundary: 2304 ASCII runes encode to 4608 UTF-16LE bytes = 6144
// base64 chars, exactly one full line plus the terminator.
func TestComposeOneShotStdinFramingRoundTrip(t *testing.T) {
	bindingScale := strings.Repeat("# binding-create-scale padding line 0123456789\n", 800)        // ~37KB script
	updateScale := strings.Repeat("# binding-update-scale padding line 0123456789 abcdef\n", 1600) // ~80KB script, >200KB stdin
	cases := []struct {
		name   string
		script string
		secret string
	}{
		{"empty script empty secret", "", ""},
		{"empty script leading-newline secret", "", "\ns3cr3t-after-empty"},
		{"small script", "Write-Output 'héllo ✓'", "s3cr3t-pÄss"},
		{"small script empty secret", "Get-Service", ""},
		{"small script leading-newline secret", "Get-Service", "\nsecond-read-starts-here"},
		{"small script multi-line secret", "Get-Service", "line1\nline2\n"},
		{"exactly one full 6144 line", strings.Repeat("a", 2304), "s"},
		{"one line plus a short tail", strings.Repeat("a", 2305), "s"},
		{"binding-create scale ~37KB script", bindingScale, "s3cr3t-binding"},
		{"binding-update scale >200KB stdin", updateScale, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := composeOneShotStdin(tc.script, tc.secret)
			// (a)+(b): every script line <= the bound, terminator present.
			b64, remainder, terminated := simulateOneShotBootstrapFraming(raw)
			if !terminated {
				t.Fatalf("framed stdin (%d bytes) has no empty-line terminator", len(raw))
			}
			for i, line := range strings.Split(strings.TrimSuffix(raw[:len(raw)-len(remainder)], "\n\n"), "\n") {
				if len(line) > oneShotScriptLineSize {
					t.Errorf("script line %d length = %d, want <= oneShotScriptLineSize %d", i, len(line), oneShotScriptLineSize)
				}
			}
			// (c): concatenation is the pre-change payload byte-identical.
			if want := encodePowerShell(tc.script); b64 != want {
				t.Errorf("concatenated lines = %d chars, want encodePowerShell(script) = %d chars (pre-change payload)", len(b64), len(want))
			}
			if got := decodePowerShell(t, b64); got != tc.script {
				t.Errorf("decoded framed script = %d bytes, want the exact %d-byte script", len(got), len(tc.script))
			}
			// (d): secret remainder byte-identical.
			if remainder != tc.secret {
				t.Errorf("remainder = %q, want %q (byte-identical after terminator)", remainder, tc.secret)
			}
			t.Logf("script %d bytes -> framed stdin %d bytes (delta vs single-line %+d)", len(tc.script), len(raw), len(raw)-(len(encodePowerShell(tc.script))+1+len(tc.secret)))
		})
	}
	// EOF before the terminator: the Go mirror of the bootstrap loop
	// must report unterminated (the real bootstrap throws there —
	// pinned at source level in TestOneShotBootstrapEOFBeforeTerminatorThrows).
	for _, raw := range []string{"", "abc", "abc\n", "abc\ndef\n", "abc\ndef"} {
		if _, _, terminated := simulateOneShotBootstrapFraming(raw); terminated {
			t.Errorf("truncated stream %q reported terminated, want EOF-before-terminator", raw)
		}
	}
}

// recordingWriteCloser records every Write size and the concatenated
// bytes for writeOneShotStdin unit tests (F06 attempt 2).
type recordingWriteCloser struct {
	buf    strings.Builder
	sizes  []int
	closes int
}

func (w *recordingWriteCloser) Write(p []byte) (int, error) {
	w.sizes = append(w.sizes, len(p))
	return w.buf.Write(p)
}

func (w *recordingWriteCloser) Close() error {
	w.closes++
	return nil
}

// writeOneShotStdin must deliver a payload well above the binding-create
// size (~100KB stdin) in bounded chunks of at most oneShotStdinChunkSize
// bytes, byte-exact and in order, closing the writer (channel EOF)
// exactly once (F06 attempt 2). The paced pauses make this take
// ~(len/chunk)*oneShotStdinPace; the test timeout budget absorbs that.
func TestWriteOneShotStdin_ChunksAndClosesOnce(t *testing.T) {
	payload := strings.Repeat("a", 100_000) + "\n" + "s3cr3t-remainder"
	w := &recordingWriteCloser{}
	stop := make(chan struct{})
	if err := writeOneShotStdin(w, payload, context.Background(), stop); err != nil {
		t.Fatalf("writeOneShotStdin: %v", err)
	}
	if got := w.buf.String(); got != payload {
		t.Fatalf("delivered %d bytes, want %d byte-exact", len(got), len(payload))
	}
	if w.closes != 1 {
		t.Errorf("writer closes = %d, want exactly 1 (single CloseWrite EOF)", w.closes)
	}
	if len(w.sizes) < 2 {
		t.Fatalf("writes = %v, want the payload chunked into multiple writes", w.sizes)
	}
	for i, sz := range w.sizes {
		if sz > oneShotStdinChunkSize {
			t.Errorf("write %d size = %d, want <= oneShotStdinChunkSize %d", i, sz, oneShotStdinChunkSize)
		}
	}
}

// A closed stop channel must abort delivery between chunks (the
// runOneShot abort path closes it on ctx/idle expiry): the error wraps
// context.Canceled, delivery stops far short of the full payload, and
// the writer is still closed exactly once so no half-close is lost.
func TestWriteOneShotStdin_StopAbortsBetweenChunks(t *testing.T) {
	payload := strings.Repeat("b", 100_000)
	w := &recordingWriteCloser{}
	stop := make(chan struct{})
	close(stop)
	err := writeOneShotStdin(w, payload, context.Background(), stop)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got := w.buf.Len(); got >= len(payload) {
		t.Errorf("delivered %d bytes despite stop, want a partial delivery", got)
	}
	if w.closes != 1 {
		t.Errorf("writer closes = %d, want exactly 1 even on abort", w.closes)
	}
}

// A cancelled context must abort delivery between chunks with the
// context error (runOneShot relies on this when the caller's budget
// expires mid-delivery) and still close the writer once.
func TestWriteOneShotStdin_ContextCancelAbortsBetweenChunks(t *testing.T) {
	payload := strings.Repeat("c", 100_000)
	w := &recordingWriteCloser{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := writeOneShotStdin(w, payload, ctx, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got := w.buf.Len(); got >= len(payload) {
		t.Errorf("delivered %d bytes despite cancellation, want a partial delivery", got)
	}
	if w.closes != 1 {
		t.Errorf("writer closes = %d, want exactly 1 even on cancellation", w.closes)
	}
}

// scriptedWriteCloser records writes like recordingWriteCloser and can
// fire a hook after a chosen write (to close stop / cancel ctx truly
// mid-stream, not before the first chunk) or fail a chosen write with a
// sentinel error (a pure delivery failure, F06 attempt 2).
type scriptedWriteCloser struct {
	buf        strings.Builder
	sizes      []int
	closes     int
	afterWrite func(nWrites int)
	failAt     int // 1-based write number that fails; 0 = never
	failErr    error
}

func (w *scriptedWriteCloser) Write(p []byte) (int, error) {
	n := len(w.sizes) + 1
	w.sizes = append(w.sizes, len(p))
	if w.failAt > 0 && n == w.failAt {
		return 0, w.failErr
	}
	written, err := w.buf.Write(p)
	if w.afterWrite != nil {
		w.afterWrite(n)
	}
	return written, err
}

func (w *scriptedWriteCloser) Close() error {
	w.closes++
	return nil
}

// A stop closed mid-stream (after several chunks already delivered, the
// shape of the runOneShot abort path) must halt delivery at the next
// between-chunks check: exactly the chunks written before the stop land,
// the error wraps context.Canceled, and the writer still closes once.
// The pre-closed-stop test above only proves the degenerate first-chunk
// case; this pins the mid-stream stop.
func TestWriteOneShotStdin_StopAfterSeveralChunks(t *testing.T) {
	payload := strings.Repeat("b", 100_000)
	w := &scriptedWriteCloser{}
	stop := make(chan struct{})
	w.afterWrite = func(n int) {
		if n == 3 {
			close(stop)
		}
	}
	err := writeOneShotStdin(w, payload, context.Background(), stop)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got, want := w.buf.Len(), 3*oneShotStdinChunkSize; got != want {
		t.Errorf("delivered = %d bytes, want exactly %d (3 chunks before the mid-stream stop)", got, want)
	}
	if len(w.sizes) != 3 {
		t.Errorf("writes = %d, want exactly 3 (no chunk may be written after the stop)", len(w.sizes))
	}
	if w.closes != 1 {
		t.Errorf("writer closes = %d, want exactly 1 even on abort", w.closes)
	}
}

// A context cancelled mid-stream (caller's budget expiring while the
// paced writer is still delivering) must halt delivery at the next
// between-chunks check with the context error and a single close — the
// mid-stream counterpart of the pre-cancelled test above.
func TestWriteOneShotStdin_CtxCancelAfterSeveralChunks(t *testing.T) {
	payload := strings.Repeat("c", 100_000)
	w := &scriptedWriteCloser{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.afterWrite = func(n int) {
		if n == 3 {
			cancel()
		}
	}
	err := writeOneShotStdin(w, payload, ctx, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got, want := w.buf.Len(), 3*oneShotStdinChunkSize; got != want {
		t.Errorf("delivered = %d bytes, want exactly %d (3 chunks before the mid-stream cancel)", got, want)
	}
	if len(w.sizes) != 3 {
		t.Errorf("writes = %d, want exactly 3 (no chunk may be written after cancellation)", len(w.sizes))
	}
	if w.closes != 1 {
		t.Errorf("writer closes = %d, want exactly 1 even on cancellation", w.closes)
	}
}

// A write error from the underlying channel mid-delivery (peer went
// away) must propagate verbatim (errors.Is) with the bytes accepted so
// far left as the partial delivery, and the writer still closes exactly
// once. This is the unit-level half of the runOneShot delivery-failure
// surface; the run-level half is TestOneShotEarlyRemoteExitDeliveryFailureSurfaces.
func TestWriteOneShotStdin_WriteErrorPropagatesAndClosesOnce(t *testing.T) {
	sentinel := errors.New("channel closed during stdin delivery")
	w := &scriptedWriteCloser{failAt: 3, failErr: sentinel}
	err := writeOneShotStdin(w, strings.Repeat("d", 100_000), context.Background(), nil)
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want the write sentinel via errors.Is", err)
	}
	if got, want := w.buf.Len(), 2*oneShotStdinChunkSize; got != want {
		t.Errorf("delivered = %d bytes, want %d (only the chunks before the failing write)", got, want)
	}
	if w.closes != 1 {
		t.Errorf("writer closes = %d, want exactly 1 even on write error", w.closes)
	}
}

// End to end through the in-process SSH tier (F06 attempts 2+3): a script
// whose framed stdin payload (~213KB) exceeds every current IIS
// envelope — binding create ~100KB, binding update ~206KB (measured in
// TestIISBindingCreate_PayloadSizePin) — must arrive byte-exact at the
// server (the sshtest mirror's ReadLine loop concatenates the
// <= oneShotScriptLineSize lines back to the exact script, secret
// remainder after the terminator intact, secret never on the command
// line) and the canned response must come back. Markers are pinned
// disabled, so this also pins the markers-disabled (const bootstrap)
// path executing end to end through sshtest. Honest limit: the
// x/crypto/ssh test server has no Win32-OpenSSH single-long-line
// ReadLine stall, so this proves framed delivery integrity and the
// paced-writer plumbing, never the Windows stall itself — the lab
// harness ladder on rerun is the validator for that.
func TestOneShotLargePayloadStdinIntegrity(t *testing.T) {
	t.Setenv(oneShotBootstrapMarkersEnv, "")
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	// ~80KB of comment padding (the harness ladder's large shape) plus a
	// non-ASCII tail so UTF-16LE fidelity rides along.
	var sb strings.Builder
	for sb.Len() < 80*1024 {
		sb.WriteString("# large payload padding line: the quick brown fox 0123456789\n")
	}
	script := sb.String() + "Write-Output 'héllo ✓'\n"
	const secret = "s3cr3t-large-payload"
	if n := len(composeOneShotStdin(script, secret)); n <= 206_000 {
		t.Fatalf("test payload stdin = %d bytes, want > 206000 (above the largest IIS envelope)", n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	stdout, _, err := c.RunPowerShell5WithInput(ctx, script, secret)
	if err != nil {
		t.Fatalf("RunPowerShell5WithInput (large payload): %v", err)
	}
	if !strings.Contains(stdout, "ok") {
		t.Errorf("stdout = %q, want the canned response", stdout)
	}
	if strings.Contains(srv.Command(), "s3cr3t-large-payload") {
		t.Error("secret leaked onto the command line")
	}
	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if strings.Contains(reqs[0].scriptB64, "\n") {
		t.Error("server script payload still contains a newline: the framing loop must have concatenated the split lines")
	}
	if got := decodePowerShell(t, reqs[0].scriptB64); got != script {
		t.Errorf("server concatenated script decodes to %d bytes, want the exact %d-byte script", len(got), len(script))
	}
	if reqs[0].secretB64 != secret {
		t.Errorf("secret remainder = %q, want %q", reqs[0].secretB64, secret)
	}
	// Markers disabled: the exec command must be the const bootstrap
	// (loop form), never the marker variant.
	cmd := srv.Command()
	if fields := strings.Fields(cmd); len(fields) == 0 || decodePowerShell(t, fields[len(fields)-1]) != oneShotBootstrap {
		t.Errorf("markers-disabled exec command does not decode to the const oneShotBootstrap")
	}
}

// Marker-variant twin of TestOneShotLargePayloadStdinIntegrity (F06
// attempt 3): with WINDOWS_BOOTSTRAP_MARKERS enabled, runOneShot must
// select the marker bootstrap (oneShotCommandFor with this call's
// correlation id) instead of the const one, and the framed delivery must
// still be byte-exact end to end through sshtest — the marker variant
// carries the same short-line ReadLine loop, so its framing protocol is
// pinned behaviourally here, not only at source level
// (TestOneShotBootstrapMarkers_EnvGateAndShape /
// TestOneShotBootstrapEOFBeforeTerminatorThrows pin the script text).
// The correlation id is generated inside runOneShot, so it is recovered
// from the decoded command's $wcCorr assignment and the whole decoded
// bootstrap is then compared byte-for-byte against
// oneShotBootstrapWithMarkers(corr). Same honest limit as the const
// twin: framing integrity only, never the Windows stall itself.
func TestOneShotLargePayloadStdinIntegrityWithMarkers(t *testing.T) {
	t.Setenv(oneShotBootstrapMarkersEnv, "1")
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	var sb strings.Builder
	for sb.Len() < 80*1024 {
		sb.WriteString("# large payload padding line: the quick brown fox 0123456789\n")
	}
	script := sb.String() + "Write-Output 'héllo ✓'\n"
	const secret = "s3cr3t-markers-variant" // gitleaks:allow -- deliberate fake fixture, not a real credential
	if n := len(composeOneShotStdin(script, secret)); n <= 206_000 {
		t.Fatalf("test payload stdin = %d bytes, want > 206000 (above the largest IIS envelope)", n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	stdout, _, err := c.RunPowerShell5WithInput(ctx, script, secret)
	if err != nil {
		t.Fatalf("RunPowerShell5WithInput (large payload, markers enabled): %v", err)
	}
	if !strings.Contains(stdout, "ok") {
		t.Errorf("stdout = %q, want the canned response", stdout)
	}
	if strings.Contains(srv.Command(), secret) {
		t.Error("secret leaked onto the command line")
	}
	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if strings.Contains(reqs[0].scriptB64, "\n") {
		t.Error("server script payload still contains a newline: the framing loop must have concatenated the split lines")
	}
	if got := decodePowerShell(t, reqs[0].scriptB64); got != script {
		t.Errorf("server concatenated script decodes to %d bytes, want the exact %d-byte script", len(got), len(script))
	}
	if reqs[0].secretB64 != secret {
		t.Errorf("secret remainder = %q, want %q", reqs[0].secretB64, secret)
	}
	// Markers enabled: the exec command must decode to the marker
	// variant for this call's correlation id — byte-for-byte.
	fields := strings.Fields(srv.Command())
	if len(fields) == 0 {
		t.Fatal("server recorded no exec command")
	}
	decoded := decodePowerShell(t, fields[len(fields)-1])
	if decoded == oneShotBootstrap {
		t.Fatal("markers-enabled exec command decoded to the const bootstrap, want the marker variant")
	}
	const corrAnchor = "$wcCorr = '"
	i := strings.Index(decoded, corrAnchor)
	if i < 0 {
		t.Fatalf("decoded marker bootstrap carries no $wcCorr assignment:\n%s", decoded)
	}
	rest := decoded[i+len(corrAnchor):]
	end := strings.Index(rest, "'")
	if end <= 0 {
		t.Fatalf("decoded marker bootstrap $wcCorr value is unterminated:\n%s", decoded)
	}
	corr := rest[:end]
	if want := oneShotBootstrapWithMarkers(corr); decoded != want {
		t.Errorf("decoded exec bootstrap = marker variant for a different correlation id or shape (recovered corr %q):\n got:\n%s\nwant:\n%s", corr, decoded, want)
	}
}

// Truncated one-shot framing at the sshtest tier (F06 attempt 3): a raw
// SSH peer sends script lines and then EOF (half-close) WITHOUT the
// empty-line terminator. The real PowerShell bootstrap throws on the
// null ReadLine there (source-pinned in
// TestOneShotBootstrapEOFBeforeTerminatorThrows — Windows behaviour
// itself is NOT proven here); this test pins the honest behavioural
// half available in-process: the sshtest mirror (serveOneShot) must
// record no request and serve no canned stdout for a truncated frame,
// so a truncated script can never silently "execute" in the fake tier
// and make the integrity tests above vacuous on that shape. Two
// truncated shapes reach the same mirror branch: complete lines then
// EOF, and a final partial line with no newline then EOF.
func TestOneShotTruncatedFramingServesNothing(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true})

	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	conn, err := ssh.Dial("tcp", srv.Addr, &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(srv.HostKey),
		Timeout:         testTimeout,
	})
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	truncated := []struct {
		name string
		data string
	}{
		{"lines then EOF, no terminator", "QUJD\nREVG\n"},
		{"partial final line then EOF", "QUJD\nRE"},
	}
	for _, tc := range truncated {
		session, err := conn.NewSession()
		if err != nil {
			t.Fatalf("%s: NewSession: %v", tc.name, err)
		}
		stdin, err := session.StdinPipe()
		if err != nil {
			t.Fatalf("%s: StdinPipe: %v", tc.name, err)
		}
		var out bytes.Buffer
		session.Stdout = &out
		if err := session.Start(oneShotCommand()); err != nil {
			t.Fatalf("%s: Start: %v", tc.name, err)
		}
		if _, err := io.WriteString(stdin, tc.data); err != nil {
			t.Fatalf("%s: writing truncated frame: %v", tc.name, err)
		}
		if err := stdin.Close(); err != nil {
			t.Fatalf("%s: closing stdin (EOF before terminator): %v", tc.name, err)
		}
		waitErr := make(chan error, 1)
		go func() { waitErr <- session.Wait() }()
		select {
		case werr := <-waitErr:
			if werr == nil {
				t.Errorf("%s: session.Wait = nil, want an error (the mirror serves nothing and sends no exit-status for a truncated frame)", tc.name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: session did not end within 5s of EOF before the terminator", tc.name)
		}
		if strings.Contains(out.String(), "ok") {
			t.Errorf("%s: stdout = %q, want no canned response for a truncated frame", tc.name, out.String())
		}
	}
	if reqs := srv.Requests(); len(reqs) != 0 {
		t.Errorf("server recorded %d requests for truncated frames, want 0 (a truncated script must never execute, in the fake tier either)", len(reqs))
	} else {
		t.Logf("truncated framing recorded 0 requests and served no stdout, as required")
	}
}

// stableGoroutineBaseline samples runtime.NumGoroutine until the count
// is unchanged across three consecutive samples (all goroutines spawned
// so far have started or exited), so a later comparison can attribute a
// persistent +1 to a leaked goroutine rather than to startup jitter.
func stableGoroutineBaseline(t *testing.T) int {
	t.Helper()
	prev := runtime.NumGoroutine()
	stable := 0
	for i := 0; i < 100 && stable < 3; i++ {
		time.Sleep(20 * time.Millisecond)
		cur := runtime.NumGoroutine()
		if cur == prev {
			stable++
		} else {
			stable = 0
			prev = cur
		}
	}
	t.Logf("goroutine baseline (stable): %d", prev)
	return prev
}

// Start-error path (F06 attempt 2): when the server rejects the exec
// request, session.Start fails before the started gate ever opens. The
// writer goroutine parked on that gate must still exit (the Start-error
// branch fires closeStopStdin) instead of leaking one goroutine per
// rejected call, and runOneShot must return the Start failure promptly.
// The goroutine-count poll is the proof of writer exit: runOneShot
// returning alone would not show it, because the result channel is
// buffered and the parked writer would simply never send. A parked
// writer shows up as a persistent baseline+1 (or +2 after two calls)
// that never settles back.
func TestOneShotStartRejectedWriterDoesNotPark(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, oneShot: true, rejectExec: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	baseline := stableGoroutineBaseline(t)

	for attempt := 1; attempt <= 2; attempt++ {
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
			defer cancel()
			_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("attempt %d: exec-rejected call must return an error, got nil", attempt)
			}
			if !strings.Contains(err.Error(), "powershell run") {
				t.Errorf("attempt %d: err = %v, want the powershell-run wrap of the Start failure", attempt, err)
			}
			// Not logging err verbatim: the ssh library's Start error
			// embeds the whole bootstrap command line.
		case <-time.After(5 * time.Second):
			t.Fatalf("attempt %d: call did not return within 5s of the exec rejection", attempt)
		}
	}

	// Exactly one dialled connection per rejected call (2 calls):
	// a Start failure is never a retryable failure kind.
	if got := srv.Connections(); got != 2 {
		t.Errorf("server saw %d connections, want 2 (one per start-rejected call, no retry)", got)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= baseline {
			t.Logf("goroutines settled back to %d (baseline %d): no writer parked on the started gate", n, baseline)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count = %d still above baseline %d 3s after two start-rejected calls: the stdin writer goroutine is likely parked on the started gate", n, baseline)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Pure delivery failure at the run level (F06 attempt 2): the remote
// accepts the exec, then exits 0 WITHOUT consuming stdin (exit-early
// server shape), so session.Wait reports success while the paced writer
// still has ~200KB undelivered. runOneShot's done case promises to
// surface exactly this ("the only surface for a pure delivery
// failure"): the call must return the stdin-delivery error, never a
// success with whatever (here: no) stdout the dead remote left behind.
// Honest limit remains: the in-process server has no Win32-OpenSSH
// single-long-line ReadLine behaviour; this pins the client's own
// error propagation, the stall itself stays for the lab harness ladder.
func TestOneShotEarlyRemoteExitDeliveryFailureSurfaces(t *testing.T) {
	noAgent(t)
	var backoffAttempts []int
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		backoffAttempts = append(backoffAttempts, nextAttempt)
		return 0
	})
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, stdout: "ok", oneShot: true, oneShotExitEarly: true,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	var sb strings.Builder
	for sb.Len() < 80*1024 {
		sb.WriteString("# large payload padding line: the quick brown fox 0123456789\n")
	}
	script := sb.String() + "Write-Output 'héllo ✓'\n"
	const secret = "s3cr3t-early-exit"
	if n := len(composeOneShotStdin(script, secret)); n <= 206_000 {
		t.Fatalf("test payload stdin = %d bytes, want > 206000 (delivery must still be in flight when the remote exits)", n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	stdout, _, err := c.RunPowerShell5WithInput(ctx, script, secret)
	if err == nil {
		t.Fatalf("early remote exit with undelivered stdin must surface a delivery error, got nil (stdout = %q): the script never ran but the call reported success", stdout)
	}
	if !strings.Contains(err.Error(), "stdin delivery") {
		t.Fatalf("err = %v, want the stdin-delivery surface (the writer failure must win over the remote's exit 0)", err)
	}
	if !strings.Contains(err.Error(), "stdin delivery (correlation os-") {
		t.Fatalf("err = %v, want the delivery wrap to name the correlation id (client.go stdin-delivery wrap; orphan-census attribution)", err)
	}
	// F13 attempt 1: the early-exit server never emits the EOF sentinel
	// (it dies before the simulated post-ReadToEnd point), so the
	// delivery-failure wrap must classify eof-unconfirmed beside the
	// correlation id.
	if !strings.Contains(err.Error(), "eof-unconfirmed") || strings.Contains(err.Error(), "eof-confirmed") {
		t.Fatalf("err = %v, want the eof-unconfirmed attribution token (no sentinel was emitted)", err)
	}
	// Attempt 2 (#615): a writer failure is never retryable (the
	// precondition requires a cleanly completed writer) — exactly
	// one session must have been dialled despite the delivery error.
	if got := srv.Connections(); got != 1 {
		t.Fatalf("server saw %d connections, want 1 (no retry on writer error)", got)
	}
	if len(backoffAttempts) != 0 {
		t.Fatalf("backoff seam consulted for nextAttempts %v, want none (writer-error delivery failure must not consult the backoff)", backoffAttempts)
	}
	t.Logf("undelivered-payload error: %v", err)
}

// Concurrent large one-shot payloads through the in-process SSH tier
// (F06 attempt 2): four workers deliver >206KB stdin payloads over four
// fresh connections at once, each with its own paced writer goroutine.
// Every payload must arrive byte-exact at the server paired with its
// own script (no cross-talk between the concurrent writers), every
// secret remainder intact, and no secret on a command line (the test
// server records only the last command, so that check covers the last
// recorded command line against all four secrets). This exercises the
// new writer goroutines concurrently — the surface a -race run would
// also cover, which this ARM64 environment cannot provide (see the
// attempt-2 test report); the assertions here are behavioural.
func TestOneShotConcurrentLargePayloadsIntegrity(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		MaxSessions: 8,
	})

	const workers = 4
	scripts := make([]string, workers)
	secrets := make([]string, workers)
	for i := range scripts {
		var sb strings.Builder
		for sb.Len() < 80*1024 {
			fmt.Fprintf(&sb, "# large payload padding worker-%d: the quick brown fox 0123456789\n", i)
		}
		scripts[i] = sb.String() + fmt.Sprintf("Write-Output 'héllo-%d ✓'\n", i)
		secrets[i] = fmt.Sprintf("s3cr3t-concurrent-%d", i)
		if n := len(composeOneShotStdin(scripts[i], secrets[i])); n <= 206_000 {
			t.Fatalf("worker %d payload stdin = %d bytes, want > 206000", i, n)
		}
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range scripts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
			defer cancel()
			stdout, _, err := c.RunPowerShell5WithInput(ctx, scripts[i], secrets[i])
			if err != nil {
				errs <- fmt.Errorf("worker %d: %w", i, err)
				return
			}
			if !strings.Contains(stdout, "ok") {
				errs <- fmt.Errorf("worker %d: stdout = %q, want the canned response", i, stdout)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	reqs := srv.Requests()
	if len(reqs) != workers {
		t.Fatalf("server recorded %d requests, want %d (one payload per worker)", len(reqs), workers)
	}
	for i := range scripts {
		found := false
		for _, r := range reqs {
			if decodePowerShell(t, r.scriptB64) == scripts[i] {
				found = true
				if r.secretB64 != secrets[i] {
					t.Errorf("worker %d secret remainder = %q, want %q", i, r.secretB64, secrets[i])
				}
			}
		}
		if !found {
			t.Errorf("worker %d payload missing or corrupted at the server (no request decodes to its exact script)", i)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(srv.Command(), secret) {
			t.Errorf("secret %q leaked onto the last recorded command line", secret)
		}
	}
}

// Fallback end to end: without pwsh.exe the client transparently serves every
// call as one powershell.exe process per call. Each call dials its own
// connection (no session is ever reused), and scripts arrive intact.
func TestFallbackToOneShotWhenPwshMissing(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true, refusePwsh: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	script := "Write-Output 'héllo ✓'"
	mustRun(t, c, script)
	mustRun(t, c, "Get-OtherThing")

	if !c.oneShot {
		t.Error("client should have pinned itself to one-shot after pwsh was refused")
	}
	if got := srv.Connections(); got != 3 {
		t.Errorf("connections = %d, want 3 (one refused pwsh attempt, then one fresh process per call)", got)
	}
	reqs := srv.Requests()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(reqs))
	}
	if got := decodePowerShell(t, reqs[0].scriptB64); got != script {
		t.Errorf("script decoded from stdin = %q, want %q", got, script)
	}
}

// Secrets under one-shot travel raw on stdin (never on the command line),
// exactly as under the persistent REPL.
func TestOneShotSecretStaysOffCommandLine(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.oneShot = true

	const secret = "correct-horse-battery-staple" + "\n"
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if _, _, err := c.RunPowerShellWithInput(ctx, "Set-Password", secret); err != nil {
		t.Fatalf("RunPowerShellWithInput: %v", err)
	}

	if strings.Contains(srv.Command(), "correct-horse") {
		t.Error("secret leaked onto the command line")
	}
	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if reqs[0].secretB64 != secret {
		t.Errorf("secret remainder = %q, want %q", reqs[0].secretB64, secret)
	}
}

// Scheduled task Create with a Password principal over the one-shot fallback
// (#101): without pwsh.exe the call is served as one powershell.exe process,
// the password travels on stdin only — never in the script body or on the
// command line — and the call succeeds end to end.
func TestScheduledTaskCreateWithPassword_OneShot(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub,
		stdout:        buildMinimalPayloadJSON(t, "PwTask", `\`),
		oneShot:       true,
		refusePwsh:    true,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	impl := NewScheduledTaskClient(c)

	const secret = "S3cr3t#Pwd!ForSchedTask-OneShot"
	pw := secret
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	state, err := impl.Create(ctx, ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID: `DOMAIN\svc`, Password: &pw, LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	})
	if err != nil {
		t.Fatalf("Create over one-shot: %v", err)
	}
	if state == nil || state.Name != "PwTask" {
		t.Fatalf("unexpected state: %+v", state)
	}

	if !c.oneShot {
		t.Error("client should have pinned itself to one-shot after pwsh was refused")
	}
	if strings.Contains(srv.Command(), secret) {
		t.Error("SECURITY: password leaked onto the command line")
	}
	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if got := decodePowerShell(t, reqs[0].scriptB64); strings.Contains(got, secret) {
		t.Error("SECURITY: password leaked into one-shot script body")
	}
	if !strings.Contains(reqs[0].secretB64, secret) {
		t.Errorf("password not piped on one-shot stdin; remainder=%q", reqs[0].secretB64)
	}
}

// Scheduled task Update with a Password principal over the one-shot fallback
// (#101): mirrors the Create path — the update is served as one
// powershell.exe process (phase=update), the password travels on stdin only
// and stays off the command line and script body.
func TestScheduledTaskUpdateWithPassword_OneShot(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub,
		stdout:        buildMinimalPayloadJSON(t, "PwTask", `\`),
		oneShot:       true,
		refusePwsh:    true,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	impl := NewScheduledTaskClient(c)

	const secret = "Rotat3d!ForSchedTask#42-OneShot"
	pw := secret
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	state, err := impl.Update(ctx, `\PwTask`, ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID: `DOMAIN\svc`, Password: &pw, LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	})
	if err != nil {
		t.Fatalf("Update over one-shot: %v", err)
	}
	if state == nil || state.Name != "PwTask" {
		t.Fatalf("unexpected state: %+v", state)
	}

	if !c.oneShot {
		t.Error("client should have pinned itself to one-shot after pwsh was refused")
	}
	if strings.Contains(srv.Command(), secret) {
		t.Error("SECURITY: password leaked onto the command line")
	}
	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if got := decodePowerShell(t, reqs[0].scriptB64); strings.Contains(got, secret) {
		t.Error("SECURITY: password leaked into one-shot script body")
	}
	if !strings.Contains(reqs[0].secretB64, secret) {
		t.Errorf("password not piped on one-shot stdin; remainder=%q", reqs[0].secretB64)
	}
}

// ReadToEnd-based scripts (file content delivery, file_acl JSON bodies)
// must observe the full stdin remainder over one-shot, including embedded
// newlines that a single ReadLine would truncate. Small deterministic case
// only: multi-MB payloads double-buffer here (ReadToEnd string + UTF-8 bytes
// + MemoryStream) — large-file behaviour is a perf follow-up, not asserted.
func TestOneShotReadToEndSeesRemainder(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.oneShot = true

	const script = `$raw=[Console]::In.ReadToEnd()`
	const remainder = "line1\nline2\n{\"path\":\"C:\\\\temp\\\\f.txt\"}\n"
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if _, _, err := c.RunPowerShellWithInput(ctx, script, remainder); err != nil {
		t.Fatalf("RunPowerShellWithInput: %v", err)
	}

	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if got := decodePowerShell(t, reqs[0].scriptB64); got != script {
		t.Errorf("script decoded from stdin = %q, want %q", got, script)
	}
	if reqs[0].secretB64 != remainder {
		t.Errorf("ReadToEnd remainder = %q, want %q", reqs[0].secretB64, remainder)
	}
}

// A non-zero exit from the one-shot process surfaces as an error carrying
// both streams, mirroring the pre-#81 transport contract.
func TestOneShotScriptErrorIsReported(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub,
		stdout:        "partial",
		stderr:        "boom",
		status:        1,
		oneShot:       true,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.oneShot = true

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	stdout, stderr, err := c.RunPowerShell(ctx, "Get-Thing")
	if err == nil {
		t.Fatal("a non-zero exit must surface as an error")
	}
	if strings.TrimSuffix(stdout, "\n") != "partial" {
		t.Errorf("stdout = %q", stdout)
	}
	if strings.TrimSuffix(stderr, "\n") != "boom" {
		t.Errorf("stderr = %q", stderr)
	}
}

// Corpus round-trip probe for #102: non-ASCII stdout must reach Go
// byte-for-byte on both transports. The canned server never executes
// PowerShell — it serves the UTF-8 envelope verbatim — so a failure here
// would implicate the Go/SSH layer, while a pass isolates the historical
// corruption to the Windows console encoding (OEM/ANSI code page on a
// redirected stdout), now forced to UTF-8 by both bootstraps. Covers the
// issue corpus: em-dash U+2014, accented Latin, CJK.
func TestTransportNonASCIIOutputRoundTripsBothTransports(t *testing.T) {
	const corpus = "em-dash \u2014 caf\u00e9 na\u00efve \u2713 \u00dcn\u00efc\u00f8d\u00e9 \u65e5\u672c\u8a9e"
	if len(corpus) == len([]rune(corpus)) {
		t.Fatal("corpus is pure ASCII, it would not exercise multi-byte handling")
	}
	canned := `{"ok":true,"data":{"description":"` + corpus + `"}}`

	t.Run("persistent", func(t *testing.T) {
		noAgent(t)
		keyPEM, pub, _ := newClientKeypair(t)
		srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: canned})

		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		})

		if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != canned {
			t.Errorf("persistent stdout = %q (%d bytes), want %q (%d bytes)", stdout, len(stdout), canned, len(canned))
		} else if !strings.Contains(stdout, "\u2014") {
			t.Errorf("persistent stdout lost the em-dash: %q", stdout)
		}
	})

	t.Run("oneShot", func(t *testing.T) {
		noAgent(t)
		keyPEM, pub, _ := newClientKeypair(t)
		srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: canned, oneShot: true})

		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		})
		c.oneShot = true

		if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != canned {
			t.Errorf("one-shot stdout = %q (%d bytes), want %q (%d bytes)", stdout, len(stdout), canned, len(canned))
		} else if !strings.Contains(stdout, "\u2014") {
			t.Errorf("one-shot stdout lost the em-dash: %q", stdout)
		}
	})
}

// ---------------------------------------------------------------------------
// Connect-phase timeout: the SSH handshake is bounded by the configured
// timeout and by the context (issue #169).
// ---------------------------------------------------------------------------

// startSilentListener accepts TCP connections and never speaks SSH: the
// stalled-handshake fixture. Accepted connections are held open (reads
// discarded) until the client goes away, mimicking an overloaded sshd, a
// half-open middlebox, or a wrong service on the SSH port.
func startSilentListener(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	addr := tcpAddr(t, ln)
	return addr.IP.String(), addr.Port
}

// A host that accepts TCP but never speaks SSH must not hang dial: the
// whole connect phase is bounded by the configured timeout.
func TestDialStalledHandshakeBoundedByTimeout(t *testing.T) {
	host, port := startSilentListener(t)
	c := newTransportTestClient(t, Config{
		Host: host, Port: port, Username: "tester",
		Password: "secret", InsecureIgnoreHostKey: BoolPtr(true), Timeout: 2 * time.Second,
	})

	start := time.Now()
	_, _, err := c.dial(context.Background())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected an error dialling a server that never speaks SSH")
	}
	if !strings.Contains(err.Error(), "handshake") {
		t.Errorf("expected a handshake error, got: %v", err)
	}
	// F10 constraint: a cfg-timeout-only expiry (background ctx, no ctx
	// deadline) is a pure connect-budget expiry and must NOT be
	// reclassified as an operation timeout, even though the socket
	// failure wraps os.ErrDeadlineExceeded under the hood.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Errorf("cfg-only handshake expiry must stay a plain transport error, got context error: %v", err)
	}
	// The 2s connect budget must bound the call: fail fast is wrong (the
	// budget was not honoured), hanging past a generous margin is wrong.
	if elapsed < 500*time.Millisecond {
		t.Errorf("dial failed after %v with a 2s timeout: the connect budget was not honoured", elapsed)
	}
	if elapsed > 30*time.Second {
		t.Errorf("dial took %v against a stalled handshake with a 2s timeout", elapsed)
	}
	t.Logf("dial failed after %v: %v", elapsed, err)
}

// Cancelling the context during a stalled handshake aborts dial promptly
// with a context error instead of waiting out the configured timeout.
func TestDialStalledHandshakeAbortedByContextCancel(t *testing.T) {
	_, port := startSilentListener(t)
	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: port, Username: "tester",
		Password: "secret", InsecureIgnoreHostKey: BoolPtr(true), Timeout: 5 * time.Minute,
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(500 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, err := c.dial(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected an error after cancelling the context mid-handshake")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected a context.Canceled error, got: %v", err)
	}
	if elapsed > 30*time.Second {
		t.Errorf("dial took %v to honour cancellation (5m configured timeout)", elapsed)
	}
	t.Logf("dial aborted after %v: %v", elapsed, err)
}

// F10 (acc-cycle 2612201206): when the ctx deadline is the bound that
// fired during the handshake, the classification must be deterministic.
// Pre-fix, dial set the socket deadline to the ctx deadline and sampled
// only ctx.Err(): if the netpoller timer won, the failure wrapped
// os.ErrDeadlineExceeded with ctx.Err() still nil and dial returned the
// plain wrap, which runEnvelope classified as transport (Kind unknown)
// instead of timeout — observed 2 of 4 live attempts. The cases below
// pin dialFailureContextError with a fixed clock (no scheduling race),
// including the exact pre-fix losing shape: ctx-derived bound, socket
// i/o timeout, ctx.Err() still nil.
func TestDialFailureContextErrorClassification(t *testing.T) {
	base := time.Now()
	bound := base.Add(100 * time.Millisecond)
	osTimeout := fmt.Errorf("ssh: handshake failed: write tcp 127.0.0.1:1->127.0.0.1:2: %w", os.ErrDeadlineExceeded)
	authFailure := errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
	refused := errors.New("dial tcp 127.0.0.1:22: connect: connection refused")

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	expiredCtx, cancelExpired := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelExpired()
	time.Sleep(10 * time.Millisecond)
	if expiredCtx.Err() == nil {
		t.Fatal("test setup: context must be expired")
	}

	tests := []struct {
		name        string
		ctx         context.Context
		err         error
		bound       time.Time
		boundIsCtx  bool
		now         time.Time
		want        error // nil = plain transport classification
		wantNotHint error
	}{
		{
			name: "socket deadline won race, ctx not yet marked done",
			ctx:  context.Background(), err: osTimeout, bound: bound, boundIsCtx: true,
			now: base.Add(50 * time.Millisecond), want: context.DeadlineExceeded,
		},
		{
			name: "now at ctx-derived bound, generic handshake error",
			ctx:  context.Background(), err: errors.New("ssh: handshake failed: EOF"), bound: bound, boundIsCtx: true,
			now: bound, want: context.DeadlineExceeded,
		},
		{
			name: "now past ctx-derived bound, generic handshake error",
			ctx:  context.Background(), err: errors.New("ssh: handshake failed: EOF"), bound: bound, boundIsCtx: true,
			now: base.Add(150 * time.Millisecond), want: context.DeadlineExceeded,
		},
		{
			name: "explicit cancel keeps ctx error",
			ctx:  cancelledCtx, err: errors.New("ssh: handshake failed: read tcp: use of closed network connection"),
			bound: bound, boundIsCtx: false, now: base, want: context.Canceled, wantNotHint: context.DeadlineExceeded,
		},
		{
			name: "expired ctx keeps ctx error",
			ctx:  expiredCtx, err: errors.New("ssh: handshake failed: EOF"),
			bound: bound, boundIsCtx: false, now: base, want: context.DeadlineExceeded,
		},
		{
			name: "cfg-only socket deadline stays plain",
			ctx:  context.Background(), err: osTimeout, bound: bound, boundIsCtx: false,
			now: base.Add(150 * time.Millisecond), want: nil, wantNotHint: context.DeadlineExceeded,
		},
		{
			name: "cfg-only bound passed with live ctx stays plain",
			ctx:  context.Background(), err: errors.New("ssh: handshake failed: EOF"), bound: bound, boundIsCtx: false,
			now: base.Add(150 * time.Millisecond), want: nil, wantNotHint: context.DeadlineExceeded,
		},
		{
			name: "auth failure before ctx deadline stays plain",
			ctx:  context.Background(), err: authFailure, bound: bound, boundIsCtx: true,
			now: base.Add(50 * time.Millisecond), want: nil, wantNotHint: context.DeadlineExceeded,
		},
		{
			name: "connection refused before ctx deadline stays plain",
			ctx:  context.Background(), err: refused, bound: bound, boundIsCtx: true,
			now: base.Add(50 * time.Millisecond), want: nil, wantNotHint: context.DeadlineExceeded,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := dialFailureContextError(tc.ctx, tc.err, tc.bound, tc.boundIsCtx, tc.now)
			if tc.want == nil {
				if got != nil {
					t.Errorf("got %v, want nil (plain transport classification)", got)
				}
				return
			}
			if !errors.Is(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if tc.wantNotHint != nil && errors.Is(got, tc.wantNotHint) {
				t.Errorf("got %v, must not also match %v", got, tc.wantNotHint)
			}
		})
	}
}

// F10 live shape at unit scale: a SHORT ctx timeout against a LONG cfg
// timeout, dialling the silent listener, repeated. Every iteration must
// classify as context.DeadlineExceeded. A single-shot assertion passes
// ~half the time pre-fix (socket timer vs context timer race), so the
// repetition is the point; post-fix the translation at the dial site
// (and, for the 1ms shape, possibly at the TCP stage dial enters first)
// makes every iteration deterministic. 100ms keeps the TCP connect on
// loopback comfortably inside the window so the handshake stage is the
// one exercised; 1ms mirrors the regress-F10 live config where either
// connect stage may be the one the deadline lands in.
func TestDialStalledHandshakeCtxDeadlineClassifiesTimeoutRepeatedly(t *testing.T) {
	_, port := startSilentListener(t)
	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: port, Username: "tester",
		Password: "secret", InsecureIgnoreHostKey: BoolPtr(true), Timeout: 5 * time.Minute,
	})

	for _, timeout := range []time.Duration{100 * time.Millisecond, time.Millisecond} {
		t.Run(timeout.String(), func(t *testing.T) {
			for i := 0; i < 20; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				start := time.Now()
				_, _, err := c.dial(ctx)
				elapsed := time.Since(start)
				cancel()
				if err == nil {
					t.Fatalf("iteration %d: expected an error with a %s ctx timeout, got nil", i, timeout)
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("iteration %d: expected context.DeadlineExceeded, got: %v", i, err)
				}
				if errors.Is(err, context.Canceled) {
					t.Errorf("iteration %d: deadline expiry must not classify as canceled: %v", i, err)
				}
				// The ctx bound, not the 5m cfg timeout, must bound the
				// call. Generous ceiling: any value near it means the
				// cfg budget leaked through.
				if elapsed > 10*time.Second {
					t.Errorf("iteration %d: dial took %v with a %s ctx timeout (5m cfg timeout)", i, elapsed, timeout)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// One-shot fallback scoping: only a healthy SSH connection that fails to
// speak the REPL bootstrap pins the client to one-shot (issue #170).
// ---------------------------------------------------------------------------

// closedPort returns a loopback port that nothing is listening on, so
// dialling it fails fast with connection refused.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := tcpAddr(t, ln).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return port
}

// A dial failure on the first call is returned as-is and must not pin the
// client to the one-shot transport: a refused connection is transient, not
// proof that pwsh.exe is missing.
func TestFirstCallDialErrorDoesNotPinOneShot(t *testing.T) {
	noAgent(t)
	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: closedPort(t), Username: "tester",
		Password: "secret", InsecureIgnoreHostKey: BoolPtr(true), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	_, _, err := c.RunPowerShell(ctx, "Get-Thing")
	if err == nil {
		t.Fatal("expected an error dialling a closed port")
	}
	t.Logf("first call failed as expected: %v", err)
	if c.oneShot {
		t.Error("transient dial failure pinned the client to one-shot")
	}
}

// A cancelled context on the first call is returned as-is, and the next
// call with a live context still establishes the persistent session: the
// subsequent calls share exactly one SSH connection.
func TestFirstCallCancelledCtxDoesNotPinOneShot(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok"})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := c.RunPowerShell(cancelled, "Get-Thing")
	if err == nil {
		t.Fatal("expected an error with an already-cancelled context")
	} else if !errors.Is(err, context.Canceled) {
		t.Errorf("expected a context.Canceled error, got: %v", err)
	}
	if c.oneShot {
		t.Fatal("cancelled first call pinned the client to one-shot")
	}

	if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
		t.Fatalf("second call: stdout = %q, want %q", stdout, "ok")
	}
	if stdout, _ := mustRun(t, c, "Get-OtherThing"); stdout != "ok" {
		t.Fatalf("third call: stdout = %q, want %q", stdout, "ok")
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("connections = %d, want 1 (persistent session reused)", got)
	}
}

// Switching to the one-shot transport is logged with the reason.
func TestOneShotFallbackIsLogged(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", oneShot: true, refusePwsh: true})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	var buf bytes.Buffer
	ctx := tflogtest.RootLogger(context.Background(), &buf)
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	if _, _, err := c.RunPowerShell(ctx, "Get-Thing"); err != nil {
		t.Fatalf("RunPowerShell: %v", err)
	}
	if !c.oneShot {
		t.Fatal("client should have fallen back to one-shot")
	}
	out := buf.String()
	if !strings.Contains(out, "falling back to one-shot") {
		t.Errorf("expected a one-shot fallback warning in logs, got: %q", out)
	} else if !strings.Contains(out, "warn") {
		t.Errorf("expected warning level in logs, got: %q", out)
	}
}

// Cancelling a one-shot call while output is streaming must not race with
// the session's copy goroutines: runOneShot closes the session and waits
// for session.Run before reading the buffers (issue #172). Run with -race
// to prove the absence of the race; the timing assertions prove the call
// still returns promptly instead of waiting out the remote command.
func TestOneShotCancelMidStream(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	lines := make([]string, 12)
	for i := range lines {
		lines[i] = fmt.Sprintf("line-%02d", i)
	}
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, stdout: strings.Join(lines, "\n"),
		oneShot: true, oneShotStreamDelay: 250 * time.Millisecond,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.oneShot = true

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := c.RunPowerShell(ctx, "Get-Thing")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a context.DeadlineExceeded error, got: %v", err)
	}
	// The full stream would take ~3s; the cancelled call must return
	// promptly instead of waiting it out.
	if elapsed > 2500*time.Millisecond {
		t.Errorf("cancelled one-shot call took %v", elapsed)
	}
	t.Logf("cancelled one-shot call returned after %v", elapsed)
}

// A server that never closes the exec channel (observed live: an orphaned
// powershell.exe holding it open after a wedged Invoke-DscResource) must
// not wedge the documented per-resource timeout: session.Close cannot
// unblock session.Run there, so runOneShot reports the context deadline
// after oneShotCancelGrace instead of waiting forever. The output buffers
// are deliberately not returned on that path (concurrent-write hazard,
// issue #172), and every caller discards output on timeout anyway.
func TestOneShotCancelServerNeverCloses(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true, oneShotHang: true,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.oneShot = true

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := c.RunPowerShell(ctx, "Get-Thing")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a context.DeadlineExceeded error, got: %v", err)
	}
	// The server never answers: the call must return at about
	// ctx deadline + oneShotCancelGrace, never at the 30s server sleep.
	if elapsed > oneShotCancelGrace+5*time.Second {
		t.Errorf("wedged one-shot call took %v, want < %v", elapsed, oneShotCancelGrace+5*time.Second)
	}
	t.Logf("wedged one-shot call returned after %v", elapsed)
}

// Idle-byte watchdog (F01/F02, issue #615 acceptance): an IIS one-shot call
// whose remote emits the 11-byte CLIXML prologue and then goes silent must
// be aborted by the idle budget carried in ctx — well before the caller's
// deadline — with a DeadlineExceeded-derived cause that runEnvelope still
// maps to EnvelopeStageTimeout and the timing-probe context
// (bytes_before_stall/time_to_first_byte_ms) preserved. The production IIS
// envelope runners arm this budget with the fixed iisOneShotIdleTimeout
// (60s); this test injects a short budget through the exact same ctx seam
// (withOneShotIdleTimeout) so the abort is observed in milliseconds, and
// the wiring of the fixed value into the IIS runners is pinned separately
// (TestIISAppPoolEnvelope_ArmsOneShotIdleWatchdog). The runner below is
// the IIS seam itself: runEnvelope over RunPowerShell5WithInput.
func TestOneShotIdleWatchdogSilentServerAbortsBeforeCallerDeadline(t *testing.T) {
	noAgent(t)
	pinOneShotRetryBackoffZero(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		oneShotHangUntilClose: true,
		oneShotHangPrefix:     "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	const idleBudget = 300 * time.Millisecond
	const callerTimeout = 20 * time.Second
	callerCtx, cancel := context.WithTimeout(context.Background(), callerTimeout)
	defer cancel()
	ctx := withOneShotIdleTimeout(callerCtx, idleBudget)

	start := time.Now()
	resp, eerr := runEnvelope(ctx, func(ctx context.Context, script, stdin string) (string, string, error) {
		return c.RunPowerShell5WithInput(ctx, script, stdin)
	}, "update", "Get-Thing", "", map[string]string{"host": "127.0.0.1"})
	elapsed := time.Since(start)

	if resp != nil {
		t.Fatalf("silent-server call must not produce an envelope response, got %+v", resp)
	}
	if eerr == nil {
		t.Fatal("silent-server call must fail via the idle watchdog, got nil error")
	}
	if eerr.Stage != EnvelopeStageTimeout {
		t.Errorf("stage = %q, want %q (watchdog abort must map like a ctx deadline)", eerr.Stage, EnvelopeStageTimeout)
	}
	if !errors.Is(eerr, context.DeadlineExceeded) {
		t.Errorf("watchdog error must wrap context.DeadlineExceeded, got %v (cause %v)", eerr, eerr.Cause)
	}
	if elapsed < idleBudget-50*time.Millisecond {
		t.Errorf("call returned after %v, before the %v silence window elapsed: watchdog did not actually wait out the idle budget", elapsed, idleBudget)
	}
	if elapsed >= callerTimeout/2 {
		t.Errorf("watchdog abort took %v, want well before the %v caller deadline", elapsed, callerTimeout)
	}
	// Attempt 2 (#615): the idle abort is retryable (writer complete,
	// no sentinel/stdout latched), so the silent server is attempted
	// oneShotMaxAttempts times — each attempt's 11-byte CLIXML
	// prologue lands in the shared timing probe (11 x
	// oneShotMaxAttempts = 55). The probe-total-across-attempts
	// semantics is the honest one: it counts every remote byte
	// observed during the call.
	if got, want := eerr.Context["bytes_before_stall"], strconv.Itoa(11*oneShotMaxAttempts); got != want {
		t.Errorf("bytes_before_stall = %q, want %s (11-byte CLIXML prologue per attempt x %d attempts, surviving in the probe)", got, want, oneShotMaxAttempts)
	}
	ttfb, err := strconv.Atoi(eerr.Context["time_to_first_byte_ms"])
	if err != nil {
		t.Errorf("time_to_first_byte_ms = %q, want a numeric value preserved across the abort", eerr.Context["time_to_first_byte_ms"])
	} else if ttfb < 0 || time.Duration(ttfb)*time.Millisecond >= elapsed {
		t.Errorf("time_to_first_byte_ms = %d, want 0 <= ttfb < elapsed %v (first byte arrived early, then silence)", ttfb, elapsed)
	}
	t.Logf("watchdog aborted silent one-shot after %v (idle budget %v, caller deadline %v)", elapsed, idleBudget, callerTimeout)
}

// Idle-byte watchdog activity reset (F01/F02): remote bytes arriving
// slower than the total call duration but faster than the idle window
// must keep resetting the timer — a total-duration interpretation of the
// budget would abort this call, the idle watchdog must let it finish.
// Bytes are paced at 200ms against a 500ms idle budget, so the call spans
// ~1.2s (> 2 windows) yet no silence ever reaches the budget.
func TestOneShotIdleWatchdogActivityResetsTimer(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	lines := []string{"progress-1", "progress-2", "progress-3", "progress-4", "progress-5", `{"ok":true,"data":{"x":1}}`}
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		stdout: strings.Join(lines, "\n"), oneShotStreamDelay: 200 * time.Millisecond,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	const idleBudget = 500 * time.Millisecond
	callerCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ctx := withOneShotIdleTimeout(callerCtx, idleBudget)

	start := time.Now()
	resp, eerr := runEnvelope(ctx, func(ctx context.Context, script, stdin string) (string, string, error) {
		return c.RunPowerShell5WithInput(ctx, script, stdin)
	}, "update", "Get-Thing", "", map[string]string{"host": "127.0.0.1"})
	elapsed := time.Since(start)

	if eerr != nil {
		t.Fatalf("paced call must succeed under the idle watchdog, got stage %q: %v", eerr.Stage, eerr)
	}
	if resp == nil || !resp.OK {
		t.Fatalf("paced call must return the ok envelope, got %+v", resp)
	}
	if elapsed <= idleBudget {
		t.Errorf("elapsed %v <= idle budget %v: the call never spanned more than one silence window, so the reset is unproven", elapsed, idleBudget)
	}
	t.Logf("paced one-shot call completed after %v with a %v idle budget (bytes every 200ms reset the timer)", elapsed, idleBudget)
}

// No-budget one-shot calls are unaffected by the idle watchdog (F01/F02
// scoping): the pinOneShot fallback serving every non-IIS resource carries
// no idle budget in ctx, so silent gaps longer than the budgets armed in
// the tests above must not cut the call. This closes the gap left by
// TestOneShotCancelServerNeverCloses, which pins a no-budget silent call
// governed by the caller ctx (deadline + grace) but would also pass with a
// hypothetical unconditional watchdog longer than its 500ms ctx: here the
// gaps (700ms) exceed the armed-budget tests' windows and the call must
// still complete, on top of the structural pin that the ctx carries no
// budget at all.
func TestOneShotNoIdleBudgetSilentGapsUnaffected(t *testing.T) {
	if got := oneShotIdleTimeoutFromContext(context.Background()); got != 0 {
		t.Fatalf("plain background ctx must carry no idle budget, got %v", got)
	}
	if got := oneShotIdleTimeoutFromContext(withOneShotIdleTimeout(context.Background(), 0)); got != 0 {
		t.Fatalf("a zero idle budget must disable the watchdog, got %v", got)
	}

	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		stdout: "line-1\nline-2\nline-3", oneShotStreamDelay: 700 * time.Millisecond,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.oneShot = true // pinOneShot fallback shape (no pwsh.exe on host)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if got := oneShotIdleTimeoutFromContext(ctx); got != 0 {
		t.Fatalf("pinOneShot-shape ctx must carry no idle budget, got %v", got)
	}

	start := time.Now()
	stdout, _, err := c.RunPowerShell(ctx, "Get-Thing")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("no-budget one-shot call with 700ms silent gaps must succeed, got: %v", err)
	}
	for _, want := range []string{"line-1", "line-2", "line-3"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to contain %q (full paced output)", stdout, want)
		}
	}
	if elapsed < 1200*time.Millisecond {
		t.Errorf("elapsed %v: the two 700ms silent gaps did not actually elapse, so the no-watchdog claim is unproven", elapsed)
	}
	t.Logf("no-budget one-shot call completed after %v across two 700ms silent gaps", elapsed)
}

// Bootstrap sub-phase markers (F06, #615 deep-dive): env-gated
// (WINDOWS_BOOTSTRAP_MARKERS=1/true). Disabled must keep the const
// bootstrap byte-identical (zero marker writes, unchanged behaviour);
// enabled renders the marker variant with all six sub-phase sites in
// protocol order and the per-call correlation id psQuote'd in.
func TestOneShotBootstrapMarkers_EnvGateAndShape(t *testing.T) {
	t.Setenv(oneShotBootstrapMarkersEnv, "")
	if oneShotBootstrapMarkersEnabled() {
		t.Fatal("markers must be disabled when WINDOWS_BOOTSTRAP_MARKERS is unset/empty")
	}
	if got, want := oneShotCommandFor("os-abc123-1", false), oneShotCommand(); got != want {
		t.Errorf("disabled markers must reuse the const bootstrap command byte-identically\n got: %s\nwant: %s", got, want)
	}

	for _, v := range []string{"1", "true", "TRUE", " true "} {
		t.Setenv(oneShotBootstrapMarkersEnv, v)
		if !oneShotBootstrapMarkersEnabled() {
			t.Errorf("markers must be enabled for WINDOWS_BOOTSTRAP_MARKERS=%q", v)
		}
	}
	t.Setenv(oneShotBootstrapMarkersEnv, "0")
	if oneShotBootstrapMarkersEnabled() {
		t.Error("markers must stay disabled for WINDOWS_BOOTSTRAP_MARKERS=0")
	}

	script := oneShotBootstrapWithMarkers("os-abc123-1")
	if !strings.Contains(script, psQuote("os-abc123-1")) {
		t.Errorf("marker bootstrap must carry the correlation id via psQuote, got:\n%s", script)
	}
	phases := []string{"'entry'", "'after-readline'", "'after-decode'", "'after-readtoend'", "'before-create'", "'after-create'"}
	prev := -1
	for _, p := range phases {
		idx := strings.Index(script, "Write-BootstrapMarker "+p)
		if idx < 0 {
			t.Errorf("marker bootstrap missing phase %s:\n%s", p, script)
			continue
		}
		if idx <= prev {
			t.Errorf("phase %s out of order (idx %d <= prev %d):\n%s", p, idx, prev, script)
		}
		prev = idx
	}
	// Protocol anchors of the attempt-3 framing loop (F12), mirroring
	// the const bootstrap.
	for _, anchor := range []string{
		"$ln=[Console]::In.ReadLine()",
		"if ($null -eq $ln) { throw 'winclient one-shot bootstrap: EOF before base64 terminator' }",
		"if ($ln -eq '') { break }",
		"$b64+=$ln",
		"$__wcSecret=[Console]::In.ReadToEnd()",
		"[ScriptBlock]::Create($code)",
		"[Console]::SetIn($__wcPrevIn)",
		"Join-Path $env:TEMP",
	} {
		if !strings.Contains(script, anchor) {
			t.Errorf("marker bootstrap must keep protocol anchor %q:\n%s", anchor, script)
		}
	}
	if strings.Contains(script, "$b64=[Console]::In.ReadLine()") {
		t.Errorf("marker bootstrap regained the single-line ReadLine form (the F12 stall locus):\n%s", script)
	}
	// Marker sites sit at the right protocol points: entry before the
	// framing loop, after-readline after the loop (terminator consumed,
	// full script accumulated), after-decode after the base64 decode
	// and before ReadToEnd (F13 option-2 granularity: a last phase of
	// after-decode parks in ReadToEnd, never in decode), after-readtoend
	// before the stdin rebind, create markers straddling
	// ScriptBlock::Create.
	readLine := strings.Index(script, "$ln=[Console]::In.ReadLine()")
	entry := strings.Index(script, "Write-BootstrapMarker 'entry'")
	if entry > readLine {
		t.Errorf("'entry' marker must precede the first ReadLine (entry=%d readline=%d)", entry, readLine)
	}
	accum := strings.Index(script, "$b64+=$ln")
	afterReadline := strings.Index(script, "Write-BootstrapMarker 'after-readline'")
	if afterReadline < accum {
		t.Errorf("'after-readline' marker must follow the framing loop accumulation (after=%d accum=%d)", afterReadline, accum)
	}
	decode := strings.Index(script, "[Convert]::FromBase64String($b64)")
	afterDecode := strings.Index(script, "Write-BootstrapMarker 'after-decode'")
	readToEnd := strings.Index(script, "$__wcSecret=[Console]::In.ReadToEnd()")
	if decode >= afterDecode || afterDecode >= readToEnd {
		t.Errorf("'after-decode' marker must sit between decode (%d) and ReadToEnd (%d), got idx %d", decode, readToEnd, afterDecode)
	}
	create := strings.Index(script, "[ScriptBlock]::Create($code)")
	before := strings.Index(script, "Write-BootstrapMarker 'before-create'")
	after := strings.Index(script, "Write-BootstrapMarker 'after-create'")
	if before >= create || create >= after {
		t.Errorf("create markers must straddle ScriptBlock::Create (before=%d create=%d after=%d)", before, create, after)
	}
	if got := oneShotCommandFor("os-abc123-1", true); got == oneShotCommand() {
		t.Error("enabled markers must change the bootstrap command (marker variant)")
	}
	if a, b := newOneShotCorrelationID(), newOneShotCorrelationID(); a == b {
		t.Errorf("correlation ids must be unique per call, got %q twice", a)
	}
}

// Watchdog abort attribution (F06, #615): an idle-watchdog abort error
// must name the per-call correlation id so the lab orphan census can
// match the aborted call to leftover marker files / powershell.exe
// processes. The silent-server shape mirrors
// TestOneShotIdleWatchdogSilentServerAbortsBeforeCallerDeadline with a
// short injected budget.
func TestOneShotWatchdogAbortCarriesCorrelation(t *testing.T) {
	noAgent(t)
	pinOneShotRetryBackoffZero(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		oneShotHangUntilClose: true,
		oneShotHangPrefix:     "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = withOneShotIdleTimeout(ctx, 300*time.Millisecond)

	_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	if err == nil {
		t.Fatal("silent one-shot call must abort via the idle watchdog, got nil error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("watchdog abort must wrap context.DeadlineExceeded, got %v", err)
	}
	if !strings.Contains(err.Error(), "correlation os-") {
		t.Errorf("watchdog abort error must carry the correlation id for the orphan census, got %q", err.Error())
	}
	t.Logf("watchdog abort attribution: %v", err)
}

// Watchdog abort must not leak the pool slot (F01/F02 + #615): with
// MaxSessions=1, a first one-shot call aborted by the idle watchdog
// (silent server) must release its semaphore slot (deferred release in
// RunPowerShell5WithInput) so the NEXT call on the same client can
// acquire and run. Attempt-2 semantics (#615): the first call's idle
// abort is retryable (writer complete, no sentinel/stdout latched),
// so the server hangs the first oneShotMaxAttempts sessions — the
// first call exhausts its bounded retry and surfaces the last
// attempt's abort — and serves the canned response afterwards, so a
// leaked slot shows up as the second call blocking in acquire until
// its own ctx expires instead of succeeding promptly. The slot is
// held across all attempts of the first call and released exactly
// once, at its final exit.
func TestOneShotWatchdogAbortReleasesPoolSlot(t *testing.T) {
	noAgent(t)
	pinOneShotRetryBackoffZero(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		stdout:                   "second-call-ok",
		oneShotHangUntilClose:    true,
		oneShotHangFirstSessions: oneShotMaxAttempts,
		oneShotHangPrefix:        "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		MaxSessions: 1,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = withOneShotIdleTimeout(ctx, 300*time.Millisecond)
	_, _, err := c.RunPowerShell5WithInput(ctx, "Get-First", "")
	if err == nil {
		t.Fatal("first (silent) one-shot call must abort via the idle watchdog, got nil error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("first call must abort as DeadlineExceeded, got %v", err)
	}
	if !strings.Contains(err.Error(), "correlation os-") {
		t.Errorf("first call abort must carry the correlation id, got %q", err.Error())
	}

	// Second call on the SAME MaxSessions=1 client: it can only reach
	// the server if the aborted first call released its pool slot. The
	// server answers this session normally, so success + canned stdout
	// is the proof; a leaked slot would park in acquire until ctx.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	ctx2 = withOneShotIdleTimeout(ctx2, 5*time.Second)
	start := time.Now()
	stdout, _, err := c.RunPowerShell5WithInput(ctx2, "Get-Second", "")
	if err != nil {
		t.Fatalf("second call after watchdog abort must proceed (pool slot leaked otherwise): %v", err)
	}
	if !strings.Contains(stdout, "second-call-ok") {
		t.Errorf("second call stdout = %q, want the canned response", stdout)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("second call took %v, want prompt completion (slot released by the abort)", elapsed)
	}
	// oneShotMaxAttempts retry-exhausted attempts of the first call + the second call.
	if got := len(srv.Requests()); got != oneShotMaxAttempts+1 {
		t.Errorf("server recorded %d one-shot requests, want %d (%d exhausted attempts + second call)", got, oneShotMaxAttempts+1, oneShotMaxAttempts)
	}
	t.Logf("second call after watchdog abort completed in %v", time.Since(start))
}

// Context-cancel abort attribution (F06, #615): the abort path is shared
// between idle-watchdog expiry and ctx expiry — both must name the
// per-call correlation id. TestOneShotWatchdogAbortCarriesCorrelation
// covers the watchdog arm; this covers the ctx.Done arm with an explicit
// cancel against the same silent-server shape.
func TestOneShotContextCancelAbortCarriesCorrelation(t *testing.T) {
	noAgent(t)
	var backoffAttempts []int
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		backoffAttempts = append(backoffAttempts, nextAttempt)
		return 0
	})
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		oneShotHangUntilClose: true,
		oneShotHangPrefix:     "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
		done <- err
	}()
	// Let the call reach the silent server, then cancel explicitly.
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	cancel()

	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("cancelled one-shot call did not return within 10s")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("cancelled call took %v to return after cancel, want prompt", elapsed)
	}
	if err == nil {
		t.Fatal("cancelled one-shot call must return an error, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("ctx-cancel abort must wrap context.Canceled, got %v", err)
	}
	if !strings.Contains(err.Error(), "correlation os-") {
		t.Errorf("ctx-cancel abort error must carry the correlation id, got %q", err.Error())
	}
	// The silent server never emits the EOF sentinel, so the shared
	// abort() attribution must classify eof-unconfirmed beside the
	// correlation id here too (text only; the Canceled wrap above is
	// the errors.Is contract).
	if !strings.Contains(err.Error(), "eof-unconfirmed") || strings.Contains(err.Error(), "eof-confirmed") {
		t.Errorf("ctx-cancel abort error must report eof-unconfirmed, got %q", err.Error())
	}
	// Attempt 2 (#615): a dead ctx blocks the retry precondition
	// outright — exactly one session must have been dialled.
	if got := srv.Connections(); got != 1 {
		t.Errorf("server saw %d connections, want 1 (no retry on ctx cancel)", got)
	}
	if len(backoffAttempts) != 0 {
		t.Errorf("backoff seam consulted for nextAttempts %v, want none (ctx-cancel abort must not consult the backoff)", backoffAttempts)
	}
	t.Logf("ctx-cancel abort attribution: %v", err)
}

// EOF-confirmation attribution on abort (F13 option 1, #615 resume
// attempt 1): the idle watchdog aborts a silent one-shot call, and the
// abort error must say whether the remote bootstrap got past ReadToEnd.
// The sshtest mirror models the two F13 shapes at its simulated
// post-ReadToEnd point: hang-before-sentinel = the mirror never emits
// the sentinel (the real bootstrap parked in ReadToEnd) →
// eof-unconfirmed; hang-after-sentinel = the mirror emits the sentinel
// at that point, then hangs (the real bootstrap past ReadToEnd,
// legitimately executing or parked in the script) → eof-confirmed.
// Honest limit: the mirror writes the sentinel itself instead of
// executing the real [Console]::Error.WriteLine bootstrap — that
// surfacing on a real Win32-OpenSSH stderr channel is pinned at
// source-shape level (TestOneShotBootstrapEOFSentinelShape + psparse
// corpus) and validated by the lab ladder, never by this tier.
func TestOneShotWatchdogAbortReportsEOFAttribution(t *testing.T) {
	cases := []struct {
		name         string
		emitSentinel bool
		hangPrefix   string
		wantToken    string
		otherToken   string
	}{
		{
			name:         "hang before sentinel reports eof-unconfirmed",
			emitSentinel: false,
			hangPrefix:   "#< CLIXML\r\n",
			wantToken:    "eof-unconfirmed",
			otherToken:   "eof-confirmed",
		},
		{
			name:         "hang after sentinel reports eof-confirmed",
			emitSentinel: true,
			hangPrefix:   "",
			wantToken:    "eof-confirmed",
			otherToken:   "eof-unconfirmed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			noAgent(t)
			pinOneShotRetryBackoffZero(t)
			keyPEM, pub, _ := newClientKeypair(t)
			srv := startTestServer(t, testServerOptions{
				authorizedKey: pub, oneShot: true,
				oneShotHangUntilClose:  true,
				oneShotHangPrefix:      tc.hangPrefix,
				oneShotEmitEOFSentinel: tc.emitSentinel,
			})

			c := newTransportTestClient(t, Config{
				Host: "127.0.0.1", Port: srv.Port, Username: "tester",
				PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
			})

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			ctx = withOneShotIdleTimeout(ctx, 300*time.Millisecond)

			_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
			if err == nil {
				t.Fatal("silent one-shot call must abort via the idle watchdog, got nil error")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("watchdog abort must still wrap context.DeadlineExceeded (token is attribution only), got %v", err)
			}
			if !strings.Contains(err.Error(), "one-shot aborted (correlation os-") {
				t.Errorf("watchdog abort error must carry the correlation id, got %q", err.Error())
			}
			if !strings.Contains(err.Error(), tc.wantToken) {
				t.Errorf("watchdog abort error must report %q, got %q", tc.wantToken, err.Error())
			}
			if strings.Contains(err.Error(), tc.otherToken) {
				t.Errorf("watchdog abort error must not report %q, got %q", tc.otherToken, err.Error())
			}
			t.Logf("watchdog abort EOF attribution: %v", err)
		})
	}
}

// Success path with the EOF sentinel present (F13 attempt 1): when the
// mirror emits the sentinel at the simulated post-ReadToEnd point and
// then serves normally, the call must still succeed — the sentinel
// neither gates finish(nil) nor pollutes stdout (the envelope stream);
// it is carried on the returned stderr only. This pins the attempt-1
// contract that sentinel presence/absence never changes the success
// decision (success is proven by the envelope/exit, not the sentinel).
func TestOneShotSuccessCarriesEOFSentinelOnStderrOnly(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, stdout: "ok", oneShot: true,
		oneShotEmitEOFSentinel: true,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	stdout, stderr, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	if err != nil {
		t.Fatalf("one-shot call with EOF sentinel must succeed, got: %v", err)
	}
	if !strings.Contains(stdout, "ok") {
		t.Errorf("stdout = %q, want the canned response", stdout)
	}
	if strings.Contains(stdout, oneShotEOFSentinel) {
		t.Errorf("stdout = %q polluted by the EOF sentinel; it belongs on stderr only", stdout)
	}
	if !strings.Contains(stderr, oneShotEOFSentinel) {
		t.Errorf("stderr = %q, want the EOF sentinel carried on stderr", stderr)
	}
	if got := len(srv.Requests()); got != 1 {
		t.Errorf("server recorded %d one-shot requests, want 1 (the call ran end to end)", got)
	}
}

// shortenOneShotDeliveryTimeout shrinks the per-attempt post-writer
// delivery watchdog for one test (the var seam mirroring
// replMaxRetainedBytes) and restores the production 15s afterwards.
func shortenOneShotDeliveryTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := oneShotDeliveryTimeout
	oneShotDeliveryTimeout = d
	t.Cleanup(func() { oneShotDeliveryTimeout = old })
}

// pinOneShotRetryBackoff replaces the inter-attempt full-jitter
// backoff seam (F15) for one test and restores the production
// crypto/rand draw afterwards. Retry-exercising tests pin it
// (usually to zero, or to a recording stub) so the suite never
// sleeps through production-scale jitter (worst 55s per exhausted
// call) and stays deterministic.
func pinOneShotRetryBackoff(t *testing.T, fn func(nextAttempt int) time.Duration) {
	t.Helper()
	old := oneShotRetryBackoff
	oneShotRetryBackoff = fn
	t.Cleanup(func() { oneShotRetryBackoff = old })
}

// pinOneShotRetryBackoffZero makes retries immediate for one test.
func pinOneShotRetryBackoffZero(t *testing.T) {
	t.Helper()
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration { return 0 })
}

// Sentinel-gated bounded retry (F13 attempt 2, ADR-0016): the first
// session accepts every stdin byte + EOF, emits only the CLIXML
// prologue, and never produces the EOF sentinel (the pre-sentinel
// park mirror). With no idle budget armed, the post-writer delivery
// watchdog (shortened via the var seam) must fire, the precondition
// (writerOK && !sentinel && !stdout && ctx alive) must pass after
// teardown, and the retry on a fresh connection must succeed —
// exactly 2 dialled sessions, indistinguishable from a one-shot
// success to the caller. MaxSessions=1 also proves the semaphore
// slot is held across attempts (a re-acquire would deadlock).
func TestOneShotDeliveryWatchdogRetriesPreSentinelStallAndSucceeds(t *testing.T) {
	noAgent(t)
	var backoffAttempts []int
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		backoffAttempts = append(backoffAttempts, nextAttempt)
		// Positive delay: exercises the timer-fire + post-timer ctx
		// recheck proceed path (the other retry stubs return 0, and
		// the ctx-cancel-in-backoff test parks on an hour).
		return 30 * time.Millisecond
	})
	shortenOneShotDeliveryTimeout(t, 300*time.Millisecond)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true, stdout: "retry-ok",
		oneShotHangUntilClose:    true,
		oneShotHangFirstSessions: 1,
		oneShotHangPrefix:        "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
		MaxSessions: 1,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	stdout, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("pre-sentinel stall must be transparently retried to success, got: %v", err)
	}
	if !strings.Contains(stdout, "retry-ok") {
		t.Errorf("stdout = %q, want the successful retry's canned response", stdout)
	}
	if got := srv.Connections(); got != 2 {
		t.Errorf("server saw %d connections, want exactly 2 (stalled attempt + one retry)", got)
	}
	if elapsed < 200*time.Millisecond {
		t.Errorf("elapsed %v: the shortened 300ms delivery watchdog did not actually wait out its window on the stalled attempt", elapsed)
	}
	t.Logf("pre-sentinel stall retried to success after %v", elapsed)

	// Slot released exactly once on the success-after-retry exit: a
	// follow-up call on the same MaxSessions=1 client must acquire
	// the slot and run (the server now serves normally). A leaked
	// slot would park this call in acquire until its ctx expires.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	start = time.Now()
	stdout, _, err = c.RunPowerShell5WithInput(ctx2, "Get-Second", "")
	if err != nil {
		t.Fatalf("follow-up call after retry-success must proceed (pool slot leaked otherwise): %v", err)
	}
	if !strings.Contains(stdout, "retry-ok") {
		t.Errorf("follow-up stdout = %q, want the canned response", stdout)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("follow-up call took %v, want prompt completion (slot released on retry-success exit)", elapsed)
	}
	if got := srv.Connections(); got != 3 {
		t.Errorf("server saw %d connections, want 3 (stalled attempt + retry + follow-up call)", got)
	}
	// The backoff seam is consulted exactly once for this call shape:
	// before attempt 2 after the retryable stall — never on the
	// initial attempt and never after the successful retry (the
	// follow-up call also succeeds first-try, adding none).
	if got := fmt.Sprint(backoffAttempts); got != "[2]" {
		t.Errorf("backoff seam consulted for nextAttempts %s, want [2] (one consultation before the single retry)", got)
	}
}

// Retry exhaustion (F13 attempt 2): every session parks
// pre-sentinel, so the call must dial exactly oneShotMaxAttempts
// sessions and surface the LAST attempt's delivery-watchdog abort —
// DeadlineExceeded-wrapping, carrying that attempt's correlation id,
// the latch-derived eof-unconfirmed token, and the attempt count —
// each attempt bounded by the shortened delivery watchdog (no idle
// budget armed: delivery is the only stall detector here).
func TestOneShotDeliveryWatchdogExhaustsAttempts(t *testing.T) {
	noAgent(t)
	var backoffAttempts []int
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		backoffAttempts = append(backoffAttempts, nextAttempt)
		return 0
	})
	shortenOneShotDeliveryTimeout(t, 250*time.Millisecond)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		oneShotHangUntilClose: true,
		oneShotHangPrefix:     "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("hang-on-every-session call must exhaust the bounded retry and fail, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exhausted abort must wrap context.DeadlineExceeded, got %v", err)
	}
	for _, want := range []string{"delivery unconfirmed", "correlation os-", "eof-unconfirmed", "attempt 5/5"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("exhausted abort error %q must contain %q (last attempt's corr/token/attempt attribution)", err.Error(), want)
		}
	}
	if got := srv.Connections(); got != oneShotMaxAttempts {
		t.Errorf("server saw %d connections, want exactly %d (maxAttempts, no more)", got, oneShotMaxAttempts)
	}
	if got := fmt.Sprint(backoffAttempts); got != "[2 3 4 5]" {
		t.Errorf("backoff seam consulted for nextAttempts %s, want [2 3 4 5] (full-jitter delay before attempts 2..5, in order)", got)
	}
	if elapsed < time.Second {
		t.Errorf("elapsed %v: 5 attempts x 250ms delivery watchdog did not elapse", elapsed)
	}
	if elapsed > 10*time.Second {
		t.Errorf("elapsed %v: exhausted call must stay bounded near 5 x (delivery + teardown)", elapsed)
	}
	t.Logf("exhausted delivery abort: %v (elapsed %v)", err, elapsed)
}

// Ctx cancel during the inter-attempt backoff (F15): the first
// session parks pre-sentinel (retryable), the seam signals entry
// and returns an hour, and the caller cancels while the loop is
// parked in the delay. The call must return PROMPTLY with the
// PREVIOUS attempt's error (attempt 1/5, delivery unconfirmed,
// DeadlineExceeded — not the ctx's Canceled) and must not dial
// again: the server would have served the retry successfully, so
// exactly 1 connection proves no new dial started.
func TestOneShotRetryBackoffCtxCancelReturnsPreviousError(t *testing.T) {
	noAgent(t)
	shortenOneShotDeliveryTimeout(t, 250*time.Millisecond)
	entered := make(chan int, 1)
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		select {
		case entered <- nextAttempt:
		default:
		}
		return time.Hour
	})
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true, stdout: "retry-ok",
		oneShotHangUntilClose:    true,
		oneShotHangFirstSessions: 1,
		oneShotHangPrefix:        "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
		done <- err
	}()

	select {
	case nextAttempt := <-entered:
		if nextAttempt != 2 {
			t.Fatalf("backoff seam consulted for nextAttempt %d, want 2 (delay before the first retry)", nextAttempt)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("call never entered the retry backoff after the stalled first attempt")
	}

	start := time.Now()
	cancel()
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("call cancelled during backoff did not return within 5s")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("cancel-during-backoff return took %v, want prompt", elapsed)
	}
	if err == nil {
		t.Fatal("cancel during backoff must return the previous attempt's error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("previous-attempt error must wrap context.DeadlineExceeded, got %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Errorf("cancel during backoff must preserve the previous attempt's error, not surface ctx Canceled, got %v", err)
	}
	for _, want := range []string{"delivery unconfirmed", "eof-unconfirmed", "attempt 1/5"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("previous-attempt error %q must contain %q", err.Error(), want)
		}
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("server saw %d connections, want exactly 1 (no new dial after cancel during backoff)", got)
	}
	t.Logf("cancel during backoff returned previous error promptly (no new dial): %v", err)
}

// Ctx cancel on the zero-delay backoff path (reviewer LOW, attempt
// 3): the seam cancels ctx synchronously and then returns 0, so no
// timer ever runs and only the unconditional post-delay ctx.Err()
// recheck can stop the loop. The cancellation is therefore fully
// synchronised with the seam return — the recheck deterministically
// observes a cancelled ctx before the next attempt starts, with no
// real sleep and no check-to-dial race in play. The call must return
// the PREVIOUS attempt's error (attempt 1/5, delivery unconfirmed,
// DeadlineExceeded — not the ctx's Canceled and not a fresh dial
// error) after exactly one seam consultation, and the server must
// have seen exactly 1 connection (it would have served the retry
// successfully had the loop proceeded).
func TestOneShotRetryBackoffZeroDelayCtxCancelReturnsPreviousError(t *testing.T) {
	noAgent(t)
	shortenOneShotDeliveryTimeout(t, 250*time.Millisecond)
	var backoffAttempts []int
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		backoffAttempts = append(backoffAttempts, nextAttempt)
		cancel()
		return 0
	})
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true, stdout: "retry-ok",
		oneShotHangUntilClose:    true,
		oneShotHangFirstSessions: 1,
		oneShotHangPrefix:        "#< CLIXML\r\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	if err == nil {
		t.Fatal("cancel at a zero backoff delay must return the previous attempt's error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("previous-attempt error must wrap context.DeadlineExceeded, got %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Errorf("zero-delay cancel must preserve the previous attempt's error, not surface ctx Canceled or a fresh dial error, got %v", err)
	}
	for _, want := range []string{"delivery unconfirmed", "eof-unconfirmed", "attempt 1/5"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("previous-attempt error %q must contain %q", err.Error(), want)
		}
	}
	if got := fmt.Sprint(backoffAttempts); got != "[2]" {
		t.Errorf("backoff seam consulted for nextAttempts %s, want [2] (consulted once, before the ctx state left by the seam is rechecked)", got)
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("server saw %d connections, want exactly 1 (no next attempt after a cancelled zero-delay recheck)", got)
	}
	t.Logf("cancel at zero backoff delay returned previous error (no next attempt): %v", err)
}

// Dial-path attempt label (ADR-0016 review): a one-shot dial failure
// never reaches the writer, so it is not retried, but its surfaced
// error must still carry the attempt label (attempt 1/5 here, the
// first and final attempt) instead of a raw dial error — an
// exhaustion whose last attempt failed at dial would otherwise lose
// the attempt context the abort paths carry. errors.Is chains are
// preserved by the %w wrap (connection-refused carries no sentinel,
// so the pin is the label text plus the underlying dial cause).
func TestOneShotDialFailureCarriesAttemptLabel(t *testing.T) {
	noAgent(t)
	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: closedPort(t), Username: "tester",
		Password: "secret", InsecureIgnoreHostKey: BoolPtr(true), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	if err == nil {
		t.Fatal("dialling a closed port must fail, got nil")
	}
	for _, want := range []string{"one-shot dial", "attempt 1/5", "dial"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("dial failure error %q must contain %q (attempt label over the raw dial cause)", err.Error(), want)
		}
	}
	t.Logf("one-shot dial failure (attempt-labelled, not retried): %v", err)
}

// No retry after the sentinel (F13 attempt 2 precondition): the
// mirror emits the EOF sentinel at its simulated post-ReadToEnd
// point and then hangs — ScriptBlock::Create may have been reached,
// so the failure is unknown-outcome and must NEVER be replayed. The
// shortened delivery watchdog fires first but disarms on the latched
// sentinel; the idle budget then aborts, and the latched sentinel
// blocks the retry: exactly 1 dialled session, token eof-confirmed
// from the latch.
func TestOneShotNoRetryAfterSentinelHang(t *testing.T) {
	noAgent(t)
	var backoffAttempts []int
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		backoffAttempts = append(backoffAttempts, nextAttempt)
		return 0
	})
	shortenOneShotDeliveryTimeout(t, 250*time.Millisecond)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		oneShotHangUntilClose:    true,
		oneShotEmitEOFSentinel:   true,
		oneShotHangFirstSessions: 0,
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = withOneShotIdleTimeout(ctx, 600*time.Millisecond)
	_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	if err == nil {
		t.Fatal("hang-after-sentinel call must abort, got nil error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("hang-after-sentinel abort must wrap context.DeadlineExceeded, got %v", err)
	}
	if !strings.Contains(err.Error(), "eof-confirmed") || strings.Contains(err.Error(), "eof-unconfirmed") {
		t.Errorf("hang-after-sentinel abort must report eof-confirmed (latched sentinel), got %q", err.Error())
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("server saw %d connections, want exactly 1 (sentinel latched: script may have executed, no retry)", got)
	}
	if len(backoffAttempts) != 0 {
		t.Errorf("backoff seam consulted for nextAttempts %v, want none (non-retryable sentinel-seen abort must not consult the backoff)", backoffAttempts)
	}
	t.Logf("hang-after-sentinel abort (no retry): %v", err)
}

// No retry when stdout was seen (F13 attempt 2 precondition): the
// mirror emits progress on stdout (which only a running script —
// past ScriptBlock::Create — can produce) and then hangs, never
// emitting the sentinel. The delivery watchdog disarms on the
// stdout latch; the idle abort that follows must not retry:
// exactly 1 dialled session.
func TestOneShotNoRetryWhenStdoutSeenHang(t *testing.T) {
	noAgent(t)
	var backoffAttempts []int
	pinOneShotRetryBackoff(t, func(nextAttempt int) time.Duration {
		backoffAttempts = append(backoffAttempts, nextAttempt)
		return 0
	})
	shortenOneShotDeliveryTimeout(t, 250*time.Millisecond)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true,
		oneShotHangUntilClose:   true,
		oneShotHangPrefix:       "#< CLIXML\r\n",
		oneShotHangStdoutPrefix: "progress-before-hang\n",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = withOneShotIdleTimeout(ctx, 600*time.Millisecond)
	_, _, err := c.RunPowerShell5WithInput(ctx, "Get-Thing", "")
	if err == nil {
		t.Fatal("stdout-seen hang must abort, got nil error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("stdout-seen abort must wrap context.DeadlineExceeded, got %v", err)
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("server saw %d connections, want exactly 1 (stdout seen: script may have executed, no retry)", got)
	}
	if len(backoffAttempts) != 0 {
		t.Errorf("backoff seam consulted for nextAttempts %v, want none (non-retryable stdout-seen abort must not consult the backoff)", backoffAttempts)
	}
	t.Logf("stdout-seen hang abort (no retry): %v", err)
}

// No retry when the idle watchdog fires mid-write (F13 attempt 2
// precondition, writer leg): a >206KB payload needs ~27 paced
// 8KB/2ms chunks (>=52ms of pace sleeps alone), so a 20ms idle
// budget deterministically aborts while the writer is still running
// — the writer then reports the abort (never a clean completion),
// so canRetryAttempt must refuse and exactly 1 session is dialled.
// The server emits no bytes before the writer completes stdin (it
// reads the framed script + remainder first), so no activity byte
// can reset the 20ms window before the abort.
func TestOneShotIdleAbortDuringWriteDoesNotRetry(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub, oneShot: true, stdout: "ok",
	})

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})

	var sb strings.Builder
	for sb.Len() < 80*1024 {
		sb.WriteString("# large payload padding line: the quick brown fox 0123456789\n")
	}
	script := sb.String() + "Write-Output 'idle-during-write'\n"
	const secret = "s3cr3t-idle-during-write"
	if n := len(composeOneShotStdin(script, secret)); n <= 206_000 {
		t.Fatalf("test payload stdin = %d bytes, want > 206000 (paced writer must still be running at 20ms)", n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = withOneShotIdleTimeout(ctx, 20*time.Millisecond)

	start := time.Now()
	_, _, err := c.RunPowerShell5WithInput(ctx, script, secret)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("idle abort during write must return an error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("idle abort during write must wrap context.DeadlineExceeded, got %v", err)
	}
	if got := srv.Connections(); got != 1 {
		t.Errorf("server saw %d connections, want exactly 1 (writer not cleanly reported: no retry)", got)
	}
	if elapsed > 5*time.Second {
		t.Errorf("call took %v, want prompt abort well before the caller deadline", elapsed)
	}
	t.Logf("idle-during-write abort (no retry): %v (elapsed %v)", err, elapsed)
}

// A multi-key server (ECDSA+ed25519+RSA, as Windows OpenSSH presents) must
// still verify against the pinned or listed type instead of failing on the
// negotiated one (issue #393). Without HostKeyAlgorithms the handshake
// prefers ECDSA first while the pin lists ed25519 or RSA, a false MITM.
func TestTransportMultiHostKeyNegotiation(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	signers := testMultiHostSigners(t)
	srv := startTestServer(t, testServerOptions{authorizedKey: pub, stdout: "ok", hostSigners: signers})

	edKey := srv.HostKeyByType(t, "ssh-ed25519")
	rsaKey := srv.HostKeyByType(t, "ssh-rsa")
	if len(srv.HostKeys) != 3 {
		t.Fatalf("multi-key server offers %d keys, want 3", len(srv.HostKeys))
	}

	t.Run("ed25519 pin", func(t *testing.T) {
		noAgent(t)
		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLineFor(edKey), Timeout: testTimeout,
		})
		if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
			t.Errorf("stdout = %q, want %q", stdout, "ok")
		}
	})

	t.Run("rsa pin", func(t *testing.T) {
		noAgent(t)
		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLineFor(rsaKey), Timeout: testTimeout,
		})
		if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
			t.Errorf("stdout = %q, want %q", stdout, "ok")
		}
	})

	t.Run("ed25519 known_hosts", func(t *testing.T) {
		noAgent(t)
		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), KnownHostsPath: knownHostsFile(t, srv.Addr, edKey), Timeout: testTimeout,
		})
		if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
			t.Errorf("stdout = %q, want %q", stdout, "ok")
		}
	})

	t.Run("rsa known_hosts", func(t *testing.T) {
		noAgent(t)
		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), KnownHostsPath: knownHostsFile(t, srv.Addr, rsaKey), Timeout: testTimeout,
		})
		if stdout, _ := mustRun(t, c, "Get-Thing"); stdout != "ok" {
			t.Errorf("stdout = %q, want %q", stdout, "ok")
		}
	})

	t.Run("wrong key of pinned type fails", func(t *testing.T) {
		noAgent(t)
		otherPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		impostor, err := ssh.NewPublicKey(otherPub)
		if err != nil {
			t.Fatalf("wrap key: %v", err)
		}
		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), HostKey: string(ssh.MarshalAuthorizedKey(impostor)), Timeout: testTimeout,
		})
		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		if _, _, err := c.RunPowerShell(ctx, "Get-Thing"); err == nil {
			t.Fatal("a wrong key of the pinned type must be rejected")
		}
	})

	t.Run("unknown host fails closed", func(t *testing.T) {
		noAgent(t)
		empty := filepath.Join(t.TempDir(), "known_hosts")
		if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
			t.Fatalf("write known_hosts: %v", err)
		}
		c := newTransportTestClient(t, Config{
			Host: "127.0.0.1", Port: srv.Port, Username: "tester",
			PrivateKey: string(keyPEM), KnownHostsPath: empty, Timeout: testTimeout,
		})
		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		_, _, err := c.RunPowerShell(ctx, "Get-Thing")
		if err == nil {
			t.Fatal("an unlisted multi-key host must be refused")
		}
		if !strings.Contains(err.Error(), "ssh-keyscan") {
			t.Errorf("error should say how to add the host, got: %v", err)
		}
	})
}

// partialWriteCloser accepts a fixed number of bytes and then fails
// (simulating a connection drop mid-request, #565), or — with
// dropFromEnd set — accepts all but the last byte and reports success
// (a short write).
type partialWriteCloser struct {
	accept      int // bytes to accept before failing
	err         error
	dropFromEnd bool // short-write success: accept len(p)-1 with nil error
}

func (w *partialWriteCloser) Write(p []byte) (int, error) {
	if w.dropFromEnd {
		return len(p) - 1, nil
	}
	return w.accept, w.err
}

func (w *partialWriteCloser) Close() error { return nil }

// #565: a REPL write failure is retry-safe only when zero bytes were
// accepted. Any accepted byte makes the outcome ambiguous (the host
// bootstrap can execute a truncated, base64-aligned request), so the
// failure must classify as a partial write — never as the retryable
// replWriteError — and the caller must not replay the request.
func TestPersistentSessionRun_PartialWriteClassification(t *testing.T) {
	boom := errors.New("connection dropped")
	cases := []struct {
		name      string
		writer    *partialWriteCloser
		wantWrite bool // expect *replWriteError (zero-byte, retry-safe)
		wantPart  bool // expect *replPartialWriteError (ambiguous)
		wantBytes int  // expected written count on the partial error (-1 = any)
	}{
		{"zero bytes accepted", &partialWriteCloser{accept: 0, err: boom}, true, false, 0},
		{"partial write then error", &partialWriteCloser{accept: 7, err: boom}, false, true, 7},
		{"short write without error", &partialWriteCloser{dropFromEnd: true}, false, true, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps := &persistentSession{
				stdin:  tc.writer,
				stdout: bufio.NewReader(strings.NewReader("")),
				stderr: bufio.NewReader(strings.NewReader("")),
				marker: "@@READY@@",
			}
			_, _, err := ps.run(context.Background(), "Write-Output hi", "")
			if err == nil {
				t.Fatal("write failure must error")
			}
			var werr *replWriteError
			var perr *replPartialWriteError
			if tc.wantWrite && !errors.As(err, &werr) {
				t.Errorf("zero-byte failure must classify as replWriteError (retry-safe), got %T: %v", err, err)
			}
			if tc.wantPart {
				if !errors.As(err, &perr) {
					t.Fatalf("partial failure must classify as replPartialWriteError, got %T: %v", err, err)
				}
				if errors.As(err, &werr) {
					t.Error("partial failure must not match the retryable replWriteError")
				}
				if tc.wantBytes >= 0 && perr.written != tc.wantBytes {
					t.Errorf("partial error written=%d, want %d", perr.written, tc.wantBytes)
				}
				if perr.total <= 0 || perr.written >= perr.total {
					t.Errorf("partial error bounds wrong: written=%d total=%d", perr.written, perr.total)
				}
				if !isSessionBroken(err) {
					t.Error("partial write must break the session (caller drops it, no reuse)")
				}
			}
		})
	}
}

// #572: oversized REPL streams are retained in capped tail form —
// memory stays bounded, the end markers still terminate the call,
// and the truncation is reported on the stderr return.
func TestReadReplResponseCapsRetainedBytes(t *testing.T) {
	const nonce = "0123456789abcdef"
	old := replMaxRetainedBytes
	replMaxRetainedBytes = 256
	defer func() { replMaxRetainedBytes = old }()

	var outSB strings.Builder
	for i := 0; i < 200; i++ {
		outSB.WriteString("stdout-line-padding-padding\n")
	}
	outSB.WriteString(replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\n")
	var errSB strings.Builder
	for i := 0; i < 200; i++ {
		errSB.WriteString("stderr-line-padding-padding\n")
	}
	errSB.WriteString(replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n")

	out, errOut, status, err := readReplResponse(
		bufio.NewReader(strings.NewReader(outSB.String())),
		bufio.NewReader(strings.NewReader(errSB.String())), nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 0 {
		t.Errorf("status = %d, want 0 (markers must still terminate capped streams)", status)
	}
	if len(out) > 256 {
		t.Errorf("retained stdout = %d bytes, want <= cap 256", len(out))
	}
	if !strings.Contains(errOut, "stdout truncated") || !strings.Contains(errOut, "stderr truncated") {
		t.Errorf("truncation must be reported on the stderr return, got tail %q", errOut[max(0, len(errOut)-200):])
	}
}

// #572: a single line far longer than the reader buffer (no newline
// until the glued end marker) must still terminate correctly via
// fragment-wise reads — ReadString would have grown unboundedly.
func TestReadReplResponseHugeSingleLineGluedMarker(t *testing.T) {
	const nonce = "0123456789abcdef"
	huge := strings.Repeat("x", 100000)
	stdout := bufio.NewReader(strings.NewReader(huge + replEndStdoutPrefix + nonce + ":1" + replEndStdoutSuffix + "\n"))
	stderr := bufio.NewReader(strings.NewReader(replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n"))

	out, _, status, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 1 {
		t.Errorf("status = %d, want 1", status)
	}
	if out != huge {
		t.Errorf("stdout = %d bytes, want the full 100000-byte line (under default cap)", len(out))
	}
}

// #572 review: CRLF line endings (the production WriteLine case) must
// strip markers exactly like LF.
func TestReadReplResponseCRLFMarkers(t *testing.T) {
	const nonce = "0123456789abcdef"
	stdout := bufio.NewReader(strings.NewReader(
		"clean\r\npartial-output" + replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\r\n"))
	stderr := bufio.NewReader(strings.NewReader(
		"warn\r\n" + replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\r\n"))

	out, errOut, status, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 0 {
		t.Errorf("status = %d, want 0", status)
	}
	if want := "clean\r\npartial-output"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if want := "warn\r\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
}

// #572 review: EOF with a glued marker and no trailing newline still
// terminates the response (the last-line check on stream error).
func TestReadReplResponseEOFGluedMarkerNoNewline(t *testing.T) {
	const nonce = "0123456789abcdef"
	stdout := bufio.NewReader(strings.NewReader(
		"data" + replEndStdoutPrefix + nonce + ":2" + replEndStdoutSuffix))
	stderr := bufio.NewReader(strings.NewReader(
		"oops" + replEndStdoutPrefix + nonce + replEndStdoutSuffix))

	out, errOut, status, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 2 {
		t.Errorf("status = %d, want 2", status)
	}
	if out != "data" || errOut != "oops" {
		t.Errorf("out=%q errOut=%q, want data/oops", out, errOut)
	}
}

// #572 review: tiny reader buffers split markers across fragments
// (inside prefix, nonce and status alike) without losing framing.
func TestReadReplResponseMarkerSplitAcrossFragments(t *testing.T) {
	const nonce = "0123456789abcdef"
	mk := func(s string) *bufio.Reader { return bufio.NewReaderSize(strings.NewReader(s), 8) }
	stdout := mk("line\n" + replEndStdoutPrefix + nonce + ":7" + replEndStdoutSuffix + "\n")
	stderr := mk("w\n" + replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n")

	out, errOut, status, err := readReplResponse(stdout, stderr, nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 7 || out != "line\n" || errOut != "w\n" {
		t.Errorf("status=%d out=%q errOut=%q, want 7/line/w", status, out, errOut)
	}
}

// #572 review: exact dropped-byte accounting and true-suffix retention
// under the cap.
func TestReadReplResponseCapExactDroppedAndSuffix(t *testing.T) {
	const nonce = "0123456789abcdef"
	old := replMaxRetainedBytes
	replMaxRetainedBytes = 256
	defer func() { replMaxRetainedBytes = old }()

	var outSB strings.Builder
	for i := 0; i < 200; i++ {
		outSB.WriteString("stdout-line-padding-padding\n")
	}
	rawOut := outSB.String()
	withMarker := rawOut + replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\n"
	var errSB strings.Builder
	errSB.WriteString(replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n")

	out, errOut, _, err := readReplResponse(
		bufio.NewReader(strings.NewReader(withMarker)),
		bufio.NewReader(strings.NewReader(errSB.String())), nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	wantDropped := len(withMarker) - 256
	if !strings.Contains(errOut, fmt.Sprintf("stdout truncated, first %d bytes dropped", wantDropped)) {
		t.Errorf("stderr note must report exact dropped count %d, got tail %q", wantDropped, errOut[max(0, len(errOut)-160):])
	}
	wantSuffix := withMarker[len(withMarker)-256:]
	wantSuffix = strings.TrimSuffix(strings.TrimSuffix(wantSuffix, "\n"), replEndStdoutPrefix+nonce+":0"+replEndStdoutSuffix)
	if out != wantSuffix {
		t.Errorf("retained stdout is not the true suffix:\n got tail %q\nwant tail %q", out[max(0, len(out)-80):], wantSuffix[max(0, len(wantSuffix)-80):])
	}
}

// #572 review: the one-shot transport caps retained output the same
// way and surfaces the truncation note to the caller.
func TestOneShotOversizedOutputCapped(t *testing.T) {
	noAgent(t)
	keyPEM, pub, _ := newClientKeypair(t)
	srv := startTestServer(t, testServerOptions{
		authorizedKey: pub,
		stdout:        strings.Repeat("x", 5000) + "\n",
		oneShot:       true,
	})
	old := replMaxRetainedBytes
	replMaxRetainedBytes = 1024
	defer func() { replMaxRetainedBytes = old }()

	c := newTransportTestClient(t, Config{
		Host: "127.0.0.1", Port: srv.Port, Username: "tester",
		PrivateKey: string(keyPEM), HostKey: srv.AuthorizedKeyLine(), Timeout: testTimeout,
	})
	c.oneShot = true
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	stdout, stderr, err := c.RunPowerShell(ctx, "Get-Thing")
	if err != nil {
		t.Fatalf("RunPowerShell: %v", err)
	}
	if len(stdout) > 1024 {
		t.Errorf("one-shot stdout retained %d bytes, want <= cap 1024", len(stdout))
	}
	if !strings.Contains(stderr, "stdout truncated") {
		t.Errorf("one-shot truncation must be reported, stderr=%q", stderr)
	}
}

// #572 review: the head-offset compaction branch (off >= 1 MiB) must
// execute correctly under a genuine flood — exact dropped count and
// true-suffix retention past multiple compactions.
func TestReadReplResponseCapCompactionFlood(t *testing.T) {
	const nonce = "0123456789abcdef"
	old := replMaxRetainedBytes
	replMaxRetainedBytes = 4096
	defer func() { replMaxRetainedBytes = old }()

	var outSB strings.Builder
	for i := 0; i < 80000; i++ { // ~2.2 MB of short lines
		outSB.WriteString("stdout-line-padding-padding\n")
	}
	rawOut := outSB.String()
	withMarker := rawOut + replEndStdoutPrefix + nonce + ":0" + replEndStdoutSuffix + "\n"
	errIn := replEndStdoutPrefix + nonce + replEndStdoutSuffix + "\n"

	out, errOut, status, err := readReplResponse(
		bufio.NewReader(strings.NewReader(withMarker)),
		bufio.NewReader(strings.NewReader(errIn)), nonce)
	if err != nil {
		t.Fatalf("readReplResponse: %v", err)
	}
	if status != 0 {
		t.Errorf("status = %d, want 0", status)
	}
	wantDropped := len(withMarker) - 4096
	if !strings.Contains(errOut, fmt.Sprintf("stdout truncated, first %d bytes dropped", wantDropped)) {
		t.Errorf("exact dropped count %d not reported; stderr tail %q", wantDropped, errOut[max(0, len(errOut)-160):])
	}
	wantSuffix := withMarker[len(withMarker)-4096:]
	wantSuffix = strings.TrimSuffix(strings.TrimSuffix(wantSuffix, "\n"), replEndStdoutPrefix+nonce+":0"+replEndStdoutSuffix)
	if out != wantSuffix {
		t.Errorf("retained stdout is not the true suffix across compactions (len got %d want %d)", len(out), len(wantSuffix))
	}
}
