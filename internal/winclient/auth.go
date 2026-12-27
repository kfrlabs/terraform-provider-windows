// SSH authentication and host identity verification.
//
// This file isolates the two security-critical decisions the client makes
// before any byte is exchanged: which credentials to offer, and whether the
// server on the other end is the one we meant to reach.
package winclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// defaultKnownHosts is the OpenSSH default, relative to the user's home.
var defaultKnownHosts = filepath.Join(".ssh", "known_hosts")

// buildAuthMethods assembles the authentication methods to offer, in the
// conventional OpenSSH order: explicit private key, then agent, then password.
// Offering several lets a server that refuses one still accept another.
//
// When the agent contributes a method, the second return value is the
// agent guard owning the agent socket, owned by the caller: it must stay
// open across handshakes and be closed when the client is done. It is
// nil when no agent is used.
func buildAuthMethods(cfg Config) ([]ssh.AuthMethod, *agentConnGuard, error) {
	var methods []ssh.AuthMethod
	var agentGuard *agentConnGuard

	signer, err := privateKeySigner(cfg)
	if err != nil {
		return nil, nil, err
	}
	if signer != nil {
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if agentRequested(cfg) {
		m, guard, agentErr := agentAuthMethod(cfg.Timeout)
		switch {
		case agentErr == nil:
			methods = append(methods, m)
			agentGuard = guard
		case cfg.UseAgent != nil && *cfg.UseAgent:
			// The operator asked for the agent explicitly, so a broken agent
			// is a configuration error rather than something to skip past.
			return nil, nil, agentErr
		}
	}

	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}

	if len(methods) == 0 {
		if agentGuard != nil {
			_ = agentGuard.Close()
		}
		return nil, nil, errors.New("winclient: no authentication method configured; set one of private_key, " +
			"private_key_path, password (or WINDOWS_PRIVATE_KEY / WINDOWS_PRIVATE_KEY_PATH / WINDOWS_PASSWORD), " +
			"or run an ssh-agent holding the key")
	}
	return methods, agentGuard, nil
}

// privateKeySigner loads and parses the configured private key, returning
// (nil, nil) when no key is configured. Error messages never echo key
// material.
func privateKeySigner(cfg Config) (ssh.Signer, error) {
	if cfg.PrivateKey != "" && cfg.PrivateKeyPath != "" {
		return nil, errors.New("winclient: private_key and private_key_path are mutually exclusive; set only one")
	}

	pem := []byte(cfg.PrivateKey)
	if len(pem) == 0 {
		if cfg.PrivateKeyPath == "" {
			return nil, nil
		}
		path, err := expandHome(cfg.PrivateKeyPath)
		if err != nil {
			return nil, err
		}
		// #nosec G304 -- the path is operator-supplied provider configuration,
		// exactly like OpenSSH's own -i flag.
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("winclient: read private key %s: %w", path, err)
		}
		pem = raw
	}

	if cfg.PrivateKeyPassphrase != "" {
		signer, err := ssh.ParsePrivateKeyWithPassphrase(pem, []byte(cfg.PrivateKeyPassphrase))
		if err != nil {
			return nil, fmt.Errorf("winclient: parse encrypted private key: %w", err)
		}
		return signer, nil
	}

	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, errors.New("winclient: private key is passphrase-protected; set private_key_passphrase " +
				"(or WINDOWS_PRIVATE_KEY_PASSPHRASE), or load the key into an ssh-agent")
		}
		return nil, fmt.Errorf("winclient: parse private key: %w", err)
	}
	return signer, nil
}

// agentRequested reports whether the ssh-agent should be consulted. Absent an
// explicit setting it follows the usual client behaviour: use the agent when
// one is advertised.
func agentRequested(cfg Config) bool {
	if cfg.UseAgent != nil {
		return *cfg.UseAgent
	}
	return os.Getenv("SSH_AUTH_SOCK") != ""
}

// defaultAgentTimeout bounds one agent operation (dial, Signers, Sign)
// when the client config carries no timeout (#573). New() defaults
// cfg.Timeout to 30s before calling buildAuthMethods, so this only
// covers direct buildAuthMethods callers and tests.
const defaultAgentTimeout = 30 * time.Second

// agentConnGuard serialises and time-bounds every ssh-agent round-trip
// (#573). The agent Signers callback historically blocked on the agent
// socket with no deadline: a wedged agent hung the provider past both
// cfg.Timeout and context cancellation. Every operation now runs under
// a connection deadline of the earlier of now+timeout and the
// in-flight dial's context bound (noted by Client.dial), and
// operations are mutex-serialised — the agent protocol is
// request/response on one socket, so concurrent handshakes sharing
// the guard can no longer interleave frames either.
//
// Failure recovery (#573 review): a deadline expiry on the pipelined
// agent client is terminal for that connection (its reader goroutine
// latches the error), so any failed round-trip closes the connection
// and marks the guard broken; the next operation lazily re-dials
// SSH_AUTH_SOCK. Close is terminal: no re-dial afterwards.
type agentConnGuard struct {
	sock    string
	timeout time.Duration
	// dialFn replaces the real unix dial in tests; nil = dial sock.
	dialFn func(ctx context.Context) (net.Conn, error)

	mu        sync.Mutex
	client    agent.Agent
	broken    bool
	closed    bool
	connPtr   atomic.Pointer[net.Conn]
	dialBound atomic.Int64 // unix-nano earliest in-flight dial bound; 0 = none, 1 = interrupt poison
	// dialCancel is the cancel func of an in-flight dial (if any),
	// published so interrupt() can abort a wedged re-dial lock-free
	// instead of letting it run to the full timeout (#663).
	dialCancel atomic.Pointer[context.CancelFunc]
	// cancelGen increments on every interrupt(); an operation captures
	// it before waiting on mu and fails fast if it changed meanwhile
	// (its dial was cancelled while queued), instead of running to a
	// fresh full timeout on a re-dialed connection (#573 review).
	cancelGen atomic.Uint64
}

func (g *agentConnGuard) curConn() net.Conn {
	if p := g.connPtr.Load(); p != nil {
		return *p
	}
	return nil
}

func (g *agentConnGuard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	if p := g.connPtr.Swap(nil); p != nil {
		return (*p).Close()
	}
	return nil
}

// noteDialContext records this dial's bound for agent operations: the
// earlier of ctx's deadline and now+timeout, earliest-wins across
// concurrent dials. The returned undo clears the hint when this dial
// returns (only if this dial's bound is still the stored one).
func (g *agentConnGuard) noteDialContext(ctx context.Context) (undo func()) {
	bound := time.Now().Add(g.timeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(bound) {
		bound = deadline
	}
	bv := bound.UnixNano()
	for {
		cur := g.dialBound.Load()
		if cur == 1 {
			// Stale interrupt poison from a dead dial: supersede it —
			// this dial's bound is authoritative now (#573 review).
			if g.dialBound.CompareAndSwap(cur, bv) {
				break
			}
			continue
		}
		if cur != 0 && cur <= bv {
			break
		}
		if g.dialBound.CompareAndSwap(cur, bv) {
			break
		}
	}
	return func() {
		for {
			cur := g.dialBound.Load()
			if cur != bv {
				return
			}
			if g.dialBound.CompareAndSwap(cur, 0) {
				return
			}
		}
	}
}

func (g *agentConnGuard) opDeadline() time.Time {
	deadline := time.Now().Add(g.timeout)
	if hint := g.dialBound.Load(); hint > 0 {
		if t := time.Unix(0, hint); t.Before(deadline) {
			deadline = t
		}
	}
	return deadline
}

// interrupt terminates the current agent connection so any in-flight
// round-trip fails promptly; wired to the dial context via
// context.AfterFunc so cancellation WITHOUT a deadline also bounds
// agent interaction (#573 review). It deliberately takes NO lock: the
// in-flight operation holds mu, and waiting for it would defeat the
// interruption. It poisons the dial hint to the epoch so an operation
// that has not started yet also fails immediately instead of racing
// the clear; the failed op then kills the connection (see
// withDeadline, which also resets the hint) and the next op re-dials.
// A concurrent dial sharing the guard loses its agent op too — it
// fails and the next call re-dials, the safe direction.
func (g *agentConnGuard) interrupt() {
	if p := g.connPtr.Load(); p != nil {
		_ = (*p).SetDeadline(time.Now().Add(-time.Second))
	}
	// Poison FIRST, then abort an in-flight (re-)dial (#663): the
	// dial has no connection to deadline yet, so without cancelling
	// it a wedged re-dial would block until its own deadline instead
	// of the interrupt. Poisoning before loading dialCancel pairs
	// with the re-check after publish in dialLocked to close the
	// lost-wakeup window: an interrupt landing between that dial's
	// pre-check and its cancel publish is either seen by the
	// re-check (poison stored first), or — if it stores poison after
	// the re-check — necessarily loads the already-published cancel
	// and calls it.
	g.dialBound.Store(1)
	if cancelPtr := g.dialCancel.Load(); cancelPtr != nil && *cancelPtr != nil {
		(*cancelPtr)()
	}
	g.cancelGen.Add(1)
}

// dialLocked (re)dials the agent socket and rebuilds the pipelined
// client. g.mu must be held. The dial runs under a context bounded
// by deadline (zero = now+timeout): a re-dial passes the operation
// deadline (opDeadline) so it cannot outlive the dial that triggered
// it, and interrupt() cancels the context to abort a wedged dial
// promptly (#663).
func (g *agentConnGuard) dialLocked(deadline time.Time) error {
	if deadline.IsZero() {
		deadline = time.Now().Add(g.timeout)
	}
	// Pre-dial poison check: an interrupt that landed before this
	// dial started aborts it immediately (consuming the poison)
	// instead of installing a fresh connection the interrupted
	// operation would only tear down.
	if g.dialBound.Load() == 1 {
		g.dialBound.CompareAndSwap(1, 0)
		return errors.New("winclient: ssh-agent operation aborted (dial context cancelled)")
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	// Publish the cancel so interrupt() can abort this dial while it
	// is in flight; clear it only if it is still ours.
	g.dialCancel.Store(&cancel)
	defer func() {
		g.dialCancel.CompareAndSwap(&cancel, nil)
		cancel()
	}()
	// Re-check the poison immediately after publishing the cancel:
	// an interrupt that landed between the pre-dial check above and
	// this publish missed the first check, and because interrupt()
	// stores the poison before loading dialCancel it either is
	// visible here or will load and call this cancel. Either way
	// the dial is aborted without dialing instead of running to
	// its deadline, and the poison is consumed here so it does not
	// spuriously fail the next dial (#663).
	if g.dialBound.Load() == 1 {
		cancel()
		g.dialBound.CompareAndSwap(1, 0)
		return errors.New("winclient: ssh-agent operation aborted (dial context cancelled)")
	}
	var conn net.Conn
	var err error
	if g.dialFn != nil {
		conn, err = g.dialFn(ctx)
	} else {
		d := net.Dialer{Timeout: g.timeout}
		conn, err = d.DialContext(ctx, "unix", g.sock) //nolint:gosec // dialing the operator-configured ssh-agent socket is intended
	}
	// Aborted dial (interrupt poison, or the deadline/cancellation
	// fired while dialing): do not install the connection. Checked
	// before the error wrap so the poison is consumed here and the
	// next operation re-dials cleanly instead of failing again.
	if g.dialBound.Load() == 1 || ctx.Err() != nil {
		if conn != nil {
			_ = conn.Close()
		}
		g.dialBound.CompareAndSwap(1, 0)
		return errors.New("winclient: ssh-agent operation aborted (dial context cancelled)")
	}
	if err != nil {
		return fmt.Errorf("winclient: connect to ssh-agent at %s: %w", g.sock, err)
	}
	g.connPtr.Store(&conn)
	g.client = agent.NewClient(conn)
	g.broken = false
	return nil
}

// killIfCurrentLocked closes the connection the current operation
// used, marks the guard broken so the next operation re-dials, and
// clears any dial hint (including an interrupt poison) so later
// operations start from a clean bound — generation-checked (#573
// review): a stale wrapper whose underlying pipelined client belonged
// to a previous connection must not tear down a healthy re-dialed
// one. g.mu must be held.
func (g *agentConnGuard) killIfCurrentLocked(want *net.Conn) {
	if g.connPtr.CompareAndSwap(want, nil) {
		_ = (*want).Close()
		g.client = nil
		g.broken = true
		g.dialBound.Store(0)
	}
}

// withDeadline runs one agent round-trip under the operation deadline,
// clearing it afterwards so an idle agent socket never carries a stale
// expired deadline into a later, unrelated operation. Any round-trip
// error kills the connection (the pipelined client cannot recover
// mid-stream); the next operation re-dials lazily.
func (g *agentConnGuard) withDeadline(fn func() error) error {
	return g.withDeadlineFor(nil, fn)
}

// withDeadlineFor is withDeadline for generation-bound operations
// (wrapped signers, #573 review): wantConn is the connection pointer
// captured when the signer was derived. If the guard has since
// re-dialed, the operation fails fast WITHOUT touching the healthy
// current connection — a stale wrapper must never kill it.
func (g *agentConnGuard) withDeadlineFor(wantConn *net.Conn, fn func() error) error {
	// Capture the interrupt generation BEFORE queueing on mu: if an
	// interrupt lands while this op waits, its dial was cancelled and
	// the op must fail fast instead of running to a fresh timeout on
	// a re-dialed connection (#573 review).
	gen := g.cancelGen.Load()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("winclient: ssh-agent connection is closed")
	}
	if g.cancelGen.Load() != gen {
		return errors.New("winclient: ssh-agent operation aborted (dial context cancelled while queued)")
	}
	if wantConn != nil && g.connPtr.Load() != wantConn {
		return errors.New("winclient: ssh-agent signer is stale (connection replaced)")
	}
	if g.broken || g.client == nil {
		if err := g.dialLocked(g.opDeadline()); err != nil {
			return err
		}
	}
	// After a possible re-dial the expected generation may be stale.
	opConn := g.connPtr.Load()
	if wantConn != nil && opConn != wantConn {
		return errors.New("winclient: ssh-agent signer is stale (connection replaced)")
	}
	conn := g.curConn()
	if err := conn.SetDeadline(g.opDeadline()); err != nil {
		// A conn that refuses a deadline (e.g. closed externally) is
		// dead weight: kill it so the next op re-dials (#573 review).
		g.killIfCurrentLocked(opConn)
		return err
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	// Re-check the interrupt poison after arming the deadline: an
	// interrupt that landed between opDeadline computation and
	// SetDeadline would otherwise be overwritten by the future
	// deadline just installed.
	if g.dialBound.Load() == 1 {
		g.killIfCurrentLocked(opConn)
		return errors.New("winclient: ssh-agent operation aborted (dial context cancelled)")
	}
	if err := fn(); err != nil {
		g.killIfCurrentLocked(opConn)
		return err
	}
	return nil
}

// signers fetches the agent's signers under deadline and wraps each so
// its Sign calls (separate agent round-trips during the handshake) are
// bounded and serialised the same way.
func (g *agentConnGuard) signers() ([]ssh.Signer, error) {
	var raw []ssh.Signer
	err := g.withDeadline(func() error {
		var ferr error
		raw, ferr = g.client.Signers()
		return ferr
	})
	if err != nil {
		return nil, err
	}
	genConn := g.connPtr.Load()
	wrapped := make([]ssh.Signer, len(raw))
	for i, s := range raw {
		wrapped[i] = &agentSignerWrapper{signer: s, guard: g, genConn: genConn}
	}
	return wrapped, nil
}

// agentSignerWrapper bounds one agent signer's Sign round-trips
// through its guard; PublicKey is local (no round-trip) and passes
// through. It implements ssh.AlgorithmSigner (#573 review): stripping
// it would make pickSignatureAlgorithm fall back to legacy ssh-rsa
// (SHA-1) for RSA agent keys, which modern servers reject.
type agentSignerWrapper struct {
	signer ssh.Signer
	guard  *agentConnGuard
	// genConn is the connection generation this signer was derived
	// from; ops fail fast (without touching the live connection) once
	// the guard has re-dialed past it (#573 review).
	genConn *net.Conn
}

var _ ssh.AlgorithmSigner = (*agentSignerWrapper)(nil)

func (w *agentSignerWrapper) PublicKey() ssh.PublicKey { return w.signer.PublicKey() }

func (w *agentSignerWrapper) Sign(rand io.Reader, challenge []byte) (*ssh.Signature, error) {
	var sig *ssh.Signature
	err := w.guard.withDeadlineFor(w.genConn, func() error {
		var ferr error
		sig, ferr = w.signer.Sign(rand, challenge)
		return ferr
	})
	return sig, err
}

func (w *agentSignerWrapper) SignWithAlgorithm(rand io.Reader, challenge []byte, algorithm string) (*ssh.Signature, error) {
	var sig *ssh.Signature
	err := w.guard.withDeadlineFor(w.genConn, func() error {
		var ferr error
		if as, ok := w.signer.(ssh.AlgorithmSigner); ok {
			sig, ferr = as.SignWithAlgorithm(rand, challenge, algorithm)
		} else {
			sig, ferr = w.signer.Sign(rand, challenge)
		}
		return ferr
	})
	return sig, err
}

// agentAuthMethod connects to the ssh-agent advertised by SSH_AUTH_SOCK
// with a bounded dial. The signers are fetched lazily at handshake time
// (under deadline and serialised by the guard), so an agent whose keys
// change between calls stays usable. The returned guard owns the agent
// socket and must stay open across handshakes; the caller closes it
// when done.
func agentAuthMethod(timeout time.Duration) (ssh.AuthMethod, *agentConnGuard, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, errors.New("winclient: ssh-agent authentication requested but SSH_AUTH_SOCK is not set")
	}
	if timeout <= 0 {
		timeout = defaultAgentTimeout
	}
	guard := &agentConnGuard{sock: sock, timeout: timeout}
	if err := guard.dialLocked(time.Time{}); err != nil {
		return nil, nil, err
	}
	return ssh.PublicKeysCallback(guard.signers), guard, nil
}

// hostKeyCallback builds the server identity check. Verification is on by
// default: callers must opt out deliberately. The second return value lists
// the host key algorithms the client may negotiate, so a server offering
// several host keys presents the one we can actually verify (issue #393):
// without it the handshake may settle on a key type we never pinned, and a
// correct pin would then fail as a false man-in-the-middle.
func hostKeyCallback(cfg Config) (ssh.HostKeyCallback, []string, error) {
	pinned := strings.TrimSpace(cfg.HostKey)

	if cfg.InsecureIgnoreHostKey != nil && *cfg.InsecureIgnoreHostKey {
		if pinned != "" || cfg.KnownHostsPath != "" {
			return nil, nil, errors.New("winclient: insecure_ignore_host_key cannot be combined with host_key or " +
				"known_hosts_path; drop insecure_ignore_host_key to keep verifying the server")
		}
		// #nosec G106 -- deliberate, documented operator opt-out.
		return ssh.InsecureIgnoreHostKey(), nil, nil
	}

	if pinned != "" {
		if cfg.KnownHostsPath != "" {
			return nil, nil, errors.New("winclient: host_key and known_hosts_path are mutually exclusive; set only one")
		}
		key, err := parseHostKey(pinned)
		if err != nil {
			return nil, nil, err
		}
		return ssh.FixedHostKey(key), hostKeyAlgorithmsForKey(key), nil
	}

	path, err := resolveKnownHosts(cfg)
	if err != nil {
		return nil, nil, err
	}
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, nil, fmt.Errorf("winclient: load known_hosts %s: %w", path, err)
	}
	return explainKnownHostsError(cb, path),
		knownHostKeyAlgorithms(path, knownHostsProbeID(cfg), knownHostsProbeAddr(cfg)), nil
}

// hostKeyAlgorithmsForKey restricts algorithm negotiation to the pinned key's
// type, so a multi-key server presents the key we pinned rather than whatever
// the handshake prefers first (issue #393). RSA negotiates as rsa-sha2-512,
// rsa-sha2-256 or the legacy ssh-rsa signature; every other type negotiates
// under its own name, including certificates.
func hostKeyAlgorithmsForKey(key ssh.PublicKey) []string {
	if key == nil {
		return nil
	}
	if key.Type() == "ssh-rsa" {
		return []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	}
	return []string{key.Type()}
}

// hostKeyAlgorithmsForKnownKeys restricts negotiation to the key types
// recorded for the host, expanding RSA as in hostKeyAlgorithmsForKey and
// de-duplicating while preserving first-seen order.
func hostKeyAlgorithmsForKnownKeys(keys []knownhosts.KnownKey) []string {
	seen := make(map[string]bool)
	var out []string
	for _, wk := range keys {
		if wk.Key == nil {
			continue
		}
		for _, algo := range hostKeyAlgorithmsForKey(wk.Key) {
			if !seen[algo] {
				seen[algo] = true
				out = append(out, algo)
			}
		}
	}
	return out
}

// knownHostKeyAlgorithms collects the key types recorded for hostname in the
// known_hosts file, so negotiation settles on a verifiable type. It probes a
// throwaway knownhosts callback with a fresh random key and reads the wanted
// keys from (*knownhosts.KeyError).Want: no new dependency, no file format
// knowledge. An unknown host (empty Want) or any probe failure returns nil,
// leaving negotiation unrestricted while the real callback still refuses the
// host closed with ssh-keyscan guidance.
func knownHostKeyAlgorithms(path, hostname string, remote net.Addr) []string {
	if hostname == "" && remote == nil {
		return nil
	}
	rawCb, err := knownhosts.New(path)
	if err != nil {
		return nil
	}
	probePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil
	}
	probeKey, err := ssh.NewPublicKey(probePub)
	if err != nil {
		return nil
	}
	err = rawCb(hostname, remote, probeKey)
	if err == nil {
		return nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) {
		return nil
	}
	if len(keyErr.Want) == 0 {
		return nil
	}
	return hostKeyAlgorithmsForKnownKeys(keyErr.Want)
}

// knownHostsProbeID renders the hostname the handshake will present to the
// host key callback, so the algorithm probe reads the same entry.
func knownHostsProbeID(cfg Config) string {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return ""
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// knownHostsProbeAddr synthesises the remote address for the algorithm probe
// when the host is a literal IP. Hostnames resolve only at dial time, so the
// probe passes nil there and matches on the hostname alone.
func knownHostsProbeAddr(cfg Config) net.Addr {
	ip := net.ParseIP(strings.TrimSpace(cfg.Host))
	if ip == nil {
		return nil
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	return &net.TCPAddr{IP: ip, Port: port}
}

// resolveKnownHosts returns the known_hosts file to trust, defaulting to the
// OpenSSH location. A missing file is an error rather than a silent bypass:
// failing closed is the whole point of verifying host identity.
func resolveKnownHosts(cfg Config) (string, error) {
	if cfg.KnownHostsPath != "" {
		path, err := expandHome(cfg.KnownHostsPath)
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(path); err != nil {
			return "", fmt.Errorf("winclient: known_hosts file %s is unreadable: %w", path, err)
		}
		return path, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("winclient: cannot locate the default known_hosts file: %w; set known_hosts_path "+
			"or host_key explicitly", err)
	}
	path := filepath.Join(home, defaultKnownHosts)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("winclient: no known_hosts file at %s: %w. Populate it with "+
			"`ssh-keyscan <host> >> %s`, or pin the server key with the provider's host_key attribute "+
			"(or WINDOWS_HOST_KEY)", path, err, path)
	}
	return path, nil
}

// explainKnownHostsError turns knownhosts' terse failures into guidance that
// distinguishes the two cases an operator must never confuse: a host we have
// simply not met yet, and a host whose key changed under us.
func explainKnownHostsError(cb ssh.HostKeyCallback, path string) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := cb(hostname, remote, key)
		if err == nil {
			return nil
		}

		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) {
			if len(keyErr.Want) > 0 {
				// Only a same-type mismatch is a possible MITM. A
				// different-type key with no entry of its own is an
				// unlisted key type, not proof the host changed its
				// key: conflating the two trains operators to ignore
				// a real attack signal (issue #393).
				for _, want := range keyErr.Want {
					if want.Key != nil && want.Key.Type() == key.Type() {
						return fmt.Errorf("winclient: HOST KEY MISMATCH for %s: the server presented %s key %s, "+
							"which does not match the entry in %s. This may be a man-in-the-middle attack. If the host "+
							"was legitimately rebuilt, remove the stale entry (`ssh-keygen -R %s -f %s`) and re-add it",
							hostname, key.Type(), ssh.FingerprintSHA256(key), path, hostname, path)
					}
				}
				return fmt.Errorf("winclient: host %s has no %s entry in %s (it offered %s key %s). Add it with "+
					"`ssh-keyscan %s >> %s` after verifying the fingerprint out of band, or pin it with the "+
					"provider's host_key attribute", hostname, key.Type(), path, key.Type(),
					ssh.FingerprintSHA256(key), hostname, path)
			}
			return fmt.Errorf("winclient: host %s is not present in %s (it offered %s key %s). Add it with "+
				"`ssh-keyscan %s >> %s` after verifying the fingerprint out of band, or pin it with the "+
				"provider's host_key attribute", hostname, path, key.Type(), ssh.FingerprintSHA256(key), hostname, path)
		}
		return err
	}
}

// parseHostKey accepts a public key in authorized_keys form
// ("ssh-ed25519 AAAA... comment") and also tolerates a full known_hosts line
// with a leading host field, which is what `ssh-keyscan` prints.
func parseHostKey(s string) (ssh.PublicKey, error) {
	line := strings.TrimSpace(s)

	if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
		return key, nil
	}
	if _, rest, found := strings.Cut(line, " "); found {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(rest))); err == nil {
			return key, nil
		}
	}
	return nil, errors.New(`winclient: could not parse host_key; expected an OpenSSH public key such as ` +
		`"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..." as printed by ssh-keyscan`)
}

// expandHome resolves a leading "~" against the current user's home directory.
func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("winclient: cannot expand %q: %w", p, err)
	}
	if p == "~" {
		return home, nil
	}
	return filepath.Join(home, p[2:]), nil
}
