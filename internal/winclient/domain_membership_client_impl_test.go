// Package winclient — unit tests for DomainMembershipClient.
//
// These tests stub the package-level seams runPowerShell (read path) and
// runPSInput (join/unjoin paths) to inject scripted stdout/stderr/err
// triples. They cover the domain-membership edge cases: already-joined and
// joined-to-other-domain pre-flights, Win32-code classification, secret
// hygiene (password on stdin, never in the script), the no-exit invariant
// (#81) and the deferred-reboot gate.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func newDMTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Host:                  "win01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// stubDMRun replaces runPowerShell and runPSInput for the duration of a test,
// capturing the script and stdin the client sends. Since #646 a joined-host
// Read also runs the AD projection through runActiveDirectoryPowerShell;
// stubDMRun stubs that seam too with a default successful Get-ADComputer
// answer (computer in OU=Servers) so pre-existing CIM-focused tests keep
// passing. Tests that exercise the AD path itself replace the AD stub via
// stubDMADRun or by assigning runActiveDirectoryPowerShell directly.
func stubDMRun(t *testing.T, fn func(script, stdin string) (string, string, error)) (func(), *string, *string) {
	t.Helper()
	prevRun := runPowerShell
	prevInput := runPSInput
	prevAD := runActiveDirectoryPowerShell
	var gotScript, gotStdin string
	runPowerShell = func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		return fn(script, "")
	}
	runPSInput = func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		gotScript = script
		gotStdin = stdin
		return fn(script, stdin)
	}
	runActiveDirectoryPowerShell = func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		return dmOK(t, map[string]any{
			"distinguished_name": "CN=WIN01,OU=Servers,DC=corp,DC=example,DC=com",
		}), "", nil
	}
	return func() {
		runPowerShell = prevRun
		runPSInput = prevInput
		runActiveDirectoryPowerShell = prevAD
	}, &gotScript, &gotStdin
}

// stubDMADRun replaces all three DM transports with script-aware handlers:
// cimFn serves the persistent-session CIM/Join/Unjoin scripts, adFn serves
// the PS 5.1 AD foundation scripts (Get-ADComputer / Move-ADObject). The
// returned pointers capture the AD script/stdin and the AD call count.
func stubDMADRun(t *testing.T,
	cimFn func(script, stdin string) (string, string, error),
	adFn func(script, stdin string) (string, string, error),
) (func(), *string, *string, *int) {
	t.Helper()
	prevRun := runPowerShell
	prevInput := runPSInput
	prevAD := runActiveDirectoryPowerShell
	var gotADScript, gotADStdin string
	adCalls := 0
	runPowerShell = func(_ context.Context, _ *Client, script string) (string, string, error) {
		return cimFn(script, "")
	}
	runPSInput = func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		return cimFn(script, stdin)
	}
	runActiveDirectoryPowerShell = func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		adCalls++
		gotADScript = script
		gotADStdin = stdin
		return adFn(script, stdin)
	}
	return func() {
		runPowerShell = prevRun
		runPSInput = prevInput
		runActiveDirectoryPowerShell = prevAD
	}, &gotADScript, &gotADStdin, &adCalls
}

func dmOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func dmErr(t *testing.T, kind, msg string) string {
	t.Helper()
	return dmErrCtx(t, kind, msg, nil)
}

// dmErrCtx is dmErr with an explicit Emit-Err context (e.g. the phase a
// Join-Domain catch stamps on its failure).
func dmErrCtx(t *testing.T, kind, msg string, ctx map[string]string) string {
	t.Helper()
	if ctx == nil {
		ctx = map[string]string{}
	}
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": ctx,
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

func fakeDMState(domain string, partOfDomain bool) map[string]any {
	return map[string]any{
		"domain":            domain,
		"part_of_domain":    partOfDomain,
		"computer_name":     "WIN01",
		"pending_reboot":    false,
		"secure_channel_ok": partOfDomain,
	}
}

// -----------------------------------------------------------------------------
// DomainMembershipError type
// -----------------------------------------------------------------------------

func TestDomainMembershipError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying")
	e := NewDomainMembershipError(DomainMembershipErrorTimeout, "join timed out", cause,
		map[string]string{"domain": "corp.example.com"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap mismatch")
	}
	msg := e.Error()
	if !strings.Contains(msg, "timeout") || !strings.Contains(msg, "join timed out") ||
		!strings.Contains(msg, "underlying") {
		t.Errorf("Error() unexpected: %q", msg)
	}
	e2 := NewDomainMembershipError(DomainMembershipErrorUnknown, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestDomainMembershipError_Is_And_IsDomainMembershipError(t *testing.T) {
	e := NewDomainMembershipError(DomainMembershipErrorBadCredentials, "x", nil, nil)
	if !errors.Is(e, ErrDomainMembershipBadCredentials) {
		t.Error("errors.Is must match by kind")
	}
	if errors.Is(e, ErrDomainMembershipDomainNotFound) {
		t.Error("errors.Is must not match a different kind")
	}
	if !IsDomainMembershipError(e, DomainMembershipErrorBadCredentials) {
		t.Error("IsDomainMembershipError must report the kind")
	}
	if IsDomainMembershipError(e, DomainMembershipErrorUnknown) {
		t.Error("IsDomainMembershipError must not report a different kind")
	}
	if IsDomainMembershipError(errors.New("plain"), DomainMembershipErrorUnknown) {
		t.Error("IsDomainMembershipError must be false for plain errors")
	}
}

// -----------------------------------------------------------------------------
// mapDomainMembershipKind
// -----------------------------------------------------------------------------

func TestMapDomainMembershipKind(t *testing.T) {
	cases := map[string]DomainMembershipErrorKind{
		"already_joined":             DomainMembershipErrorAlreadyJoined,
		"joined_to_other_domain":     DomainMembershipErrorJoinedToOtherDomain,
		"domain_not_found":           DomainMembershipErrorDomainNotFound,
		"bad_credentials":            DomainMembershipErrorBadCredentials,
		"account_exists":             DomainMembershipErrorAccountExists,
		"ou_not_found":               DomainMembershipErrorOuNotFound,
		"access_denied":              DomainMembershipErrorAccessDenied,
		"reboot_pending":             DomainMembershipErrorRebootPending,
		"timeout":                    DomainMembershipErrorTimeout,
		"invalid_parameter":          DomainMembershipErrorInvalidParameter,
		"ad_module_missing":          DomainMembershipErrorADModuleMissing,
		"ad_unavailable":             DomainMembershipErrorADUnavailable,
		"computer_account_not_found": DomainMembershipErrorComputerAccountNotFound,
		"move_access_denied":         DomainMembershipErrorMoveAccessDenied,
		"bogus":                      DomainMembershipErrorUnknown,
		"":                           DomainMembershipErrorUnknown,
	}
	for in, want := range cases {
		if got := mapDomainMembershipKind(in); got != want {
			t.Errorf("mapDomainMembershipKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestDomainMembershipRead_HappyPath(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, fakeDMState("corp.example.com", true)), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, err := dm.Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st.Domain != "corp.example.com" || !st.PartOfDomain {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.ComputerName != "WIN01" {
		t.Errorf("ComputerName = %q, want WIN01", st.ComputerName)
	}
	if !st.SecureChannelOk {
		t.Error("SecureChannelOk should be true")
	}
}

func TestDomainMembershipRead_WorkgroupHost(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, fakeDMState("WORKGROUP", false)), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, err := dm.Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st.PartOfDomain {
		t.Error("PartOfDomain should be false for a workgroup host")
	}
}

func TestDomainMembershipRead_TransportError(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return "", "boom", errors.New("winclient: powershell run: dial tcp: connection refused")
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, err := dm.Read(context.Background())
	if err == nil {
		t.Fatal("expected transport error")
	}
	if !IsDomainMembershipError(err, DomainMembershipErrorUnknown) {
		t.Errorf("transport failure must map to unknown, got %v", err)
	}
}

func TestDomainMembershipRead_Timeout(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond) // ensure the deadline has passed
	_, err := dm.Read(ctx)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !IsDomainMembershipError(err, DomainMembershipErrorTimeout) {
		t.Errorf("cancelled context must map to timeout, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// Join
// -----------------------------------------------------------------------------

func TestDomainMembershipJoin_HappyPath(t *testing.T) {
	c := newDMTestClient(t)
	restore, gotScript, gotStdin := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, map[string]any{
			"state":            fakeDMState("corp.example.com", true),
			"reboot_scheduled": false,
		}), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, res, err := dm.Join(context.Background(), DomainJoinInput{
		Domain:   "corp.example.com",
		Username: "joiner@corp.example.com",
		Password: "S3cret!",
	})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	if st == nil || st.Domain != "corp.example.com" || !st.PartOfDomain {
		t.Errorf("unexpected state: %+v", st)
	}
	if res == nil || res.RebootScheduled {
		t.Errorf("unexpected result: %+v", res)
	}
	// Secret hygiene: the password travels on stdin, never in the script.
	if strings.Contains(*gotScript, "S3cret!") {
		t.Error("join script must not contain the plaintext password")
	}
	if *gotStdin != "S3cret!\n" {
		t.Errorf("stdin = %q, want password plus newline", *gotStdin)
	}
}

func TestDomainMembershipJoin_AlreadyJoined(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmErr(t, "already_joined", "already joined"), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, _, err := dm.Join(context.Background(), DomainJoinInput{
		Domain: "corp.example.com", Username: "u", Password: "p",
	})
	if !IsDomainMembershipError(err, DomainMembershipErrorAlreadyJoined) {
		t.Errorf("want already_joined, got %v", err)
	}
}

func TestDomainMembershipJoin_JoinedToOtherDomain(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmErr(t, "joined_to_other_domain", "joined elsewhere"), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, _, err := dm.Join(context.Background(), DomainJoinInput{
		Domain: "corp.example.com", Username: "u", Password: "p",
	})
	if !IsDomainMembershipError(err, DomainMembershipErrorJoinedToOtherDomain) {
		t.Errorf("want joined_to_other_domain, got %v", err)
	}
}

func TestDomainMembershipJoin_BadCredentials(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmErr(t, "bad_credentials", "Logon failure (1326)"), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, _, err := dm.Join(context.Background(), DomainJoinInput{
		Domain: "corp.example.com", Username: "u", Password: "wrong",
	})
	if !IsDomainMembershipError(err, DomainMembershipErrorBadCredentials) {
		t.Errorf("want bad_credentials, got %v", err)
	}
}

// dmClassifierRowLiterals extracts the single-quoted literals of the first
// classifier-table line in psDomainMembershipRemainder containing needle.
// The header regex is compiled with (?i) by callers, mirroring PowerShell
// -match case-insensitivity (no PS runner in unit tests; same approach as
// TestSSHServerClassify_SetownerDeniedIsPermissionDenied).
func dmClassifierRowLiterals(t *testing.T, needle string) []string {
	t.Helper()
	for _, ln := range strings.Split(psDomainMembershipRemainder, "\n") {
		if !strings.Contains(ln, needle) {
			continue
		}
		var lits []string
		rest := ln
		for {
			start := strings.Index(rest, "'")
			if start < 0 {
				break
			}
			rest = rest[start+1:]
			end := strings.Index(rest, "'")
			if end < 0 {
				break
			}
			lits = append(lits, rest[:end])
			rest = rest[end+1:]
		}
		if len(lits) == 0 {
			t.Fatalf("classifier row %q carries no quoted literals: %q", needle, ln)
		}
		return lits
	}
	t.Fatalf("classifier row containing %q not found in psDomainMembershipRemainder", needle)
	return nil
}

// TestDomainMembershipClassify_Cycle2VerbatimMessages pins the cycle-2
// live Server 2025 Add-Computer texts (run 2612252011, scenario 10) to
// their documented kinds (F01 bad_credentials, F02 domain_not_found).
// Before the fix both messages classified as unknown because none of the
// pre-existing patterns occurred in them.
func TestDomainMembershipClassify_Cycle2VerbatimMessages(t *testing.T) {
	// F01: wrong join password.
	badCred := dmClassifierRowLiterals(t, "'bad_credentials'")
	if len(badCred) < 1 {
		t.Fatal("bad_credentials row must carry a pattern")
	}
	badCredRe := regexp.MustCompile("(?i)" + badCred[0])
	verbatimBadPassword := "Computer 'WIN-G6T8CUJDV62' failed to join domain 'lab.priv' from its current workgroup 'WORKGROUP' with following error message: The user name or password is incorrect."
	if !badCredRe.MatchString(verbatimBadPassword) {
		t.Errorf("verbatim bad-password message must match bad_credentials pattern %q: %q", badCred[0], verbatimBadPassword)
	}
	if !badCredRe.MatchString("Logon failure (1326)") {
		t.Errorf("synthetic logon-failure fixture must keep matching bad_credentials pattern %q", badCred[0])
	}
	if badCredRe.MatchString("The specified server name tfacc-nonexistent-dc.invalid cannot be resolved.") {
		t.Error("bad_credentials pattern must not swallow the domain_not_found text")
	}

	// F02: unresolvable -Server (DC-locator resolution failure). The row
	// is an AND pair scoped with 'specified server name' so generic
	// resolution texts do not classify as domain_not_found.
	resolveRow := dmClassifierRowLiterals(t, "cannot be resolved")
	if len(resolveRow) != 3 || resolveRow[2] != "domain_not_found" {
		t.Fatalf("cannot-be-resolved row must be an AND pair for domain_not_found, got %v", resolveRow)
	}
	serverNameRe := regexp.MustCompile("(?i)" + resolveRow[0])
	cannotResolveRe := regexp.MustCompile("(?i)" + resolveRow[1])
	verbatimBogusServer := "The specified server name tfacc-nonexistent-dc.invalid cannot be resolved."
	if !serverNameRe.MatchString(verbatimBogusServer) || !cannotResolveRe.MatchString(verbatimBogusServer) {
		t.Errorf("verbatim bogus-server message must match both AND patterns %q + %q: %q", resolveRow[0], resolveRow[1], verbatimBogusServer)
	}
	if serverNameRe.MatchString("The host cannot be resolved.") {
		t.Error("'specified server name' AND leg must not match a generic resolution text")
	}
	if cannotResolveRe.MatchString("The specified server name is busy.") {
		t.Error("'cannot be resolved' AND leg must not match an unrelated server-name text")
	}
}

// TestDomainMembershipClassify_Cycle3ParamIncorrect pins cycle-3 F01
// (run 2612252050, scenario 05): a malformed/metachar OUPath is refused
// by Add-Computer with Win32 87 "The parameter is incorrect." in
// phase=join. Before the fix no classifier row matched that text, so it
// classified as unknown. The scoped row maps the exact 87 phrasing to
// invalid_parameter (windows_service precedent: service_types.go equates
// error 87 "The parameter is incorrect" with invalid_parameter). The row
// is deliberately LAST in the ordered table: Classify-ByPatterns is
// first-match-wins, and the generic 87 text must not shadow more specific
// kinds when a message carries both texts (e.g. OU wording +
// "does not exist", or "user name or password is incorrect").
func TestDomainMembershipClassify_Cycle3ParamIncorrect(t *testing.T) {
	row := dmClassifierRowLiterals(t, "'invalid_parameter'")
	if len(row) != 2 || row[1] != "invalid_parameter" {
		t.Fatalf("invalid_parameter row must be a single pattern for invalid_parameter, got %v", row)
	}
	re := regexp.MustCompile("(?i)" + row[0])
	verbatim := "Computer 'WIN-G6T8CUJDV62' failed to join domain 'lab.priv' from its current workgroup 'WORKGROUP' with following error message: The parameter is incorrect."
	if !re.MatchString(verbatim) {
		t.Errorf("verbatim cycle-3 message must match invalid_parameter pattern %q: %q", row[0], verbatim)
	}
	if !re.MatchString("The parameter is incorrect.") {
		t.Errorf("bare Win32 87 text must match invalid_parameter pattern %q", row[0])
	}
	// The 87 pattern must not swallow more specific texts classified by
	// earlier rows: bad_credentials ("...password is incorrect" is NOT
	// "parameter is incorrect"), the well-formed nonexistent-OU generic
	// text (ou_not_found via the cycle-2 F03 fallback), and the
	// unresolvable-server domain_not_found text.
	for _, other := range []string{
		"The user name or password is incorrect.",
		"The system cannot find the file specified.",
		"The specified server name tfacc-nonexistent-dc.invalid cannot be resolved.",
	} {
		if re.MatchString(other) {
			t.Errorf("invalid_parameter pattern %q must not match %q", row[0], other)
		}
	}
	// Precedence pin: the invalid_parameter row must sit after every more
	// specific kind row (checked against each kind's LAST occurrence, so
	// multi-row kinds such as domain_not_found/access_denied are fully
	// above it). That is what stops a combined message (specific text +
	// "parameter is incorrect") from being shadowed to invalid_parameter.
	idxParam := strings.Index(psDomainMembershipRemainder, "'invalid_parameter'")
	if idxParam < 0 {
		t.Fatal("invalid_parameter row not found in psDomainMembershipRemainder")
	}
	for _, specific := range []string{"'bad_credentials'", "'domain_not_found'", "'account_exists'", "'ou_not_found'", "'access_denied'", "'reboot_pending'"} {
		idx := strings.LastIndex(psDomainMembershipRemainder, specific)
		if idx < 0 || idx > idxParam {
			t.Errorf("invalid_parameter row must be after the %s row(s) (specific kinds win), specific idx=%d param idx=%d", specific, idx, idxParam)
		}
	}
	// And the verbatim 87 text must not itself match the bad_credentials
	// pattern, i.e. it really reaches the invalid_parameter row under
	// first-match ordering instead of being claimed earlier.
	badCred := dmClassifierRowLiterals(t, "'bad_credentials'")
	badCredRe := regexp.MustCompile("(?i)" + badCred[0])
	if badCredRe.MatchString(verbatim) {
		t.Errorf("verbatim 87 message must not match bad_credentials pattern %q (would shadow invalid_parameter)", badCred[0])
	}
}

// TestDomainMembershipJoin_OUPathGenericFileNotFound pins the F03
// Join-context-aware remap: a nonexistent OU is refused by the DC with
// only the generic "The system cannot find the file specified." text
// (kind unknown out of PowerShell). With an OUPath supplied to Join the
// Go layer remaps it to ou_not_found keeping the message; without an
// OUPath it stays unknown; an explicit bad_credentials kind wins over
// the fallback (precedence). Likewise an explicit invalid_parameter
// kind (cycle-3 F01: Win32 87 "The parameter is incorrect." from a
// malformed OUPath DN, phase=join) must NOT be remapped to ou_not_found:
// the fallback only fires on unknown, so explicit kinds always win. The
// isolating invalid_parameter case below carries the generic
// file-not-found message itself, proving the unknown-kind gate
// (domain_membership.go:250-252) alone — independent of the message
// gate — blocks the remap.
//
// The remap is gated on Context["phase"] == "join" (stamped only by the
// Add-Computer catch in Join-Domain): a phase=preflight failure, or an
// error carrying no phase at all, keeps the generic text unknown even
// with an OUPath supplied.
func TestDomainMembershipJoin_OUPathGenericFileNotFound(t *testing.T) {
	generic := "Computer 'WIN01' failed to join domain 'lab.priv' from its current workgroup 'WORKGROUP' with following error message: The system cannot find the file specified."
	paramIncorrect := "Computer 'WIN-G6T8CUJDV62' failed to join domain 'lab.priv' from its current workgroup 'WORKGROUP' with following error message: The parameter is incorrect."
	cases := []struct {
		name   string
		phase  string
		ouPath string
		kind   string
		msg    string
		want   DomainMembershipErrorKind
	}{
		{name: "with OUPath generic becomes ou_not_found", phase: "join", ouPath: "OU=tfacc-nonexistent,DC=lab,DC=priv", kind: "unknown", msg: generic, want: DomainMembershipErrorOuNotFound},
		{name: "without OUPath generic stays unknown", phase: "join", ouPath: "", kind: "unknown", msg: generic, want: DomainMembershipErrorUnknown},
		{name: "with OUPath explicit bad_credentials wins", phase: "join", ouPath: "OU=tfacc-nonexistent,DC=lab,DC=priv", kind: "bad_credentials", msg: "The user name or password is incorrect.", want: DomainMembershipErrorBadCredentials},
		{name: "with OUPath explicit invalid_parameter (Win32 87) wins over fallback", phase: "join", ouPath: "OU=tfacc-nonexistent,DC=lab,DC=priv", kind: "invalid_parameter", msg: paramIncorrect, want: DomainMembershipErrorInvalidParameter},
		{name: "with OUPath explicit invalid_parameter with generic file-not-found message wins (kind gate)", phase: "join", ouPath: "OU=tfacc-nonexistent,DC=lab,DC=priv", kind: "invalid_parameter", msg: "The system cannot find the file specified.", want: DomainMembershipErrorInvalidParameter},
		{name: "with OUPath unrelated unknown stays unknown", phase: "join", ouPath: "OU=tfacc-nonexistent,DC=lab,DC=priv", kind: "unknown", msg: "some unexpected failure", want: DomainMembershipErrorUnknown},
		{name: "preflight phase generic stays unknown despite OUPath", phase: "preflight", ouPath: "OU=tfacc-nonexistent,DC=lab,DC=priv", kind: "unknown", msg: generic, want: DomainMembershipErrorUnknown},
		{name: "no phase generic stays unknown despite OUPath", phase: "", ouPath: "OU=tfacc-nonexistent,DC=lab,DC=priv", kind: "unknown", msg: generic, want: DomainMembershipErrorUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newDMTestClient(t)
			restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
				var ctx map[string]string
				if tc.phase != "" {
					ctx = map[string]string{"phase": tc.phase}
				}
				return dmErrCtx(t, tc.kind, tc.msg, ctx), "", nil
			})
			defer restore()

			dm := NewDomainMembershipClient(c)
			_, _, err := dm.Join(context.Background(), DomainJoinInput{
				Domain: "lab.priv", OUPath: tc.ouPath, Username: "u", Password: "p",
			})
			if !IsDomainMembershipError(err, tc.want) {
				t.Fatalf("want kind %s, got %v", tc.want, err)
			}
			var de *DomainMembershipError
			if !errors.As(err, &de) {
				t.Fatalf("error must stay a *DomainMembershipError, got %T", err)
			}
			if de.Message != tc.msg {
				t.Errorf("original message must be preserved: got %q, want %q", de.Message, tc.msg)
			}
			if tc.want == DomainMembershipErrorOuNotFound && de.Context["ou_path"] != tc.ouPath {
				t.Errorf("ou_not_found context must carry the supplied OUPath, got %v", de.Context)
			}
			if tc.want != DomainMembershipErrorOuNotFound && de.Context["ou_path"] != "" {
				t.Errorf("non-remapped error must not carry ou_path, got %v", de.Context)
			}
		})
	}
}

func TestDomainMembershipJoin_Validation(t *testing.T) {
	dm := NewDomainMembershipClient(newDMTestClient(t))
	if _, _, err := dm.Join(context.Background(), DomainJoinInput{Username: "u"}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("empty domain must fail with invalid_parameter, got %v", err)
	}
	if _, _, err := dm.Join(context.Background(), DomainJoinInput{Domain: "corp.example.com"}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("empty username must fail with invalid_parameter, got %v", err)
	}
	if _, _, err := dm.Join(context.Background(), DomainJoinInput{Domain: "corp.example.com", Username: "u"}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("empty password must fail with invalid_parameter, got %v", err)
	}
	if _, _, err := dm.Join(context.Background(), DomainJoinInput{Domain: "corp.example.com", Username: "u", Password: "   "}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("whitespace password must fail with invalid_parameter, got %v", err)
	}
}

func TestDomainMembershipJoin_QuotesInjection(t *testing.T) {
	c := newDMTestClient(t)
	restore, gotScript, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, map[string]any{
			"state":            fakeDMState("corp.example.com", true),
			"reboot_scheduled": false,
		}), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	evil := "corp.example.com'; Remove-Item C:\\ -Recurse -Force; '"
	_, _, err := dm.Join(context.Background(), DomainJoinInput{
		Domain: evil, OUPath: evil, Server: evil, Username: evil, Password: "p",
	})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	// psQuote doubles embedded quotes, so the payload cannot terminate the
	// literal. The raw unescaped payload must not appear verbatim.
	if strings.Contains(*gotScript, evil) {
		t.Error("unescaped user input found in join script")
	}
	if !strings.Contains(*gotScript, "''") {
		t.Error("expected doubled quotes from psQuote in join script")
	}
}

// TestDomainMembershipScripts_NeverExit guards the #81 invariant: scripts may
// run inside a reused PowerShell session, so "exit" would kill the session.
func TestDomainMembershipScripts_NeverExit(t *testing.T) {
	for name, body := range map[string]string{
		"header": psDomainMembershipHeader,
		"join":   psDomainJoinBody,
		"unjoin": psDomainUnjoinBody,
	} {
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(strings.ToLower(line))
			if trimmed == "exit" || strings.HasPrefix(trimmed, "exit ") ||
				strings.HasPrefix(trimmed, "exit;") || strings.HasPrefix(trimmed, "exit\t") {
				t.Errorf("%s body contains an exit statement: %q", name, line)
			}
		}
	}
}

// TestDomainMembershipJoin_DeferredRebootGate mirrors the windows_feature
// (#200) gate: shutdown.exe only when Restart was requested, with an
// explicit LASTEXITCODE check that never fails the join.
func TestDomainMembershipJoin_DeferredRebootGate(t *testing.T) {
	for _, body := range []string{psDomainJoinBody, psDomainUnjoinBody} {
		if !strings.Contains(body, "shutdown.exe /r /t 60") {
			t.Error("deferred reboot must use shutdown.exe /r /t 60")
		}
		if !strings.Contains(body, "$LASTEXITCODE -eq 0") {
			t.Error("deferred reboot must check $LASTEXITCODE explicitly")
		}
		if !strings.Contains(body, "-Restart") {
			t.Error("Add-Computer/Remove-Computer must never receive -Restart")
		}
	}
}

// -----------------------------------------------------------------------------
// Unjoin
// -----------------------------------------------------------------------------

func TestDomainMembershipUnjoin_HappyPath(t *testing.T) {
	c := newDMTestClient(t)
	restore, gotScript, gotStdin := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, map[string]any{
			"state":            fakeDMState("WORKGROUP", false),
			"already_absent":   false,
			"reboot_scheduled": true,
		}), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, res, err := dm.Unjoin(context.Background(), DomainUnjoinInput{
		Username: "joiner@corp.example.com", Password: "S3cret!", WorkgroupName: "WORKGROUP",
	})
	if err != nil {
		t.Fatalf("Unjoin: %v", err)
	}
	if st == nil || st.PartOfDomain {
		t.Errorf("unexpected state: %+v", st)
	}
	if res == nil || res.AlreadyAbsent || !res.RebootScheduled {
		t.Errorf("unexpected result: %+v", res)
	}
	if strings.Contains(*gotScript, "S3cret!") {
		t.Error("unjoin script must not contain the plaintext password")
	}
	if *gotStdin != "S3cret!\n" {
		t.Errorf("stdin = %q, want password plus newline", *gotStdin)
	}
}

func TestDomainMembershipUnjoin_AlreadyAbsent(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, map[string]any{
			"state":            fakeDMState("WORKGROUP", false),
			"already_absent":   true,
			"reboot_scheduled": false,
		}), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, res, err := dm.Unjoin(context.Background(), DomainUnjoinInput{
		Username: "u", Password: "p", WorkgroupName: "WORKGROUP",
	})
	if err != nil {
		t.Fatalf("Unjoin: %v", err)
	}
	if res == nil || !res.AlreadyAbsent {
		t.Errorf("want AlreadyAbsent=true, got %+v", res)
	}
}

func TestDomainMembershipUnjoin_Validation(t *testing.T) {
	dm := NewDomainMembershipClient(newDMTestClient(t))
	if _, _, err := dm.Unjoin(context.Background(), DomainUnjoinInput{Password: "p", WorkgroupName: "W"}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("empty username must fail with invalid_parameter, got %v", err)
	}
	if _, _, err := dm.Unjoin(context.Background(), DomainUnjoinInput{Username: "u", Password: "p"}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("empty workgroup must fail with invalid_parameter, got %v", err)
	}
	if _, _, err := dm.Unjoin(context.Background(), DomainUnjoinInput{Username: "u", WorkgroupName: "W"}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("empty password must fail with invalid_parameter, got %v", err)
	}
	if _, _, err := dm.Unjoin(context.Background(), DomainUnjoinInput{Username: "u", Password: "   ", WorkgroupName: "W"}); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
		t.Errorf("whitespace password must fail with invalid_parameter, got %v", err)
	}
}

func TestDomainMembershipJoin_MissingState(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, map[string]any{"reboot_scheduled": false}), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, _, err := dm.Join(context.Background(), DomainJoinInput{
		Domain: "corp.example.com", Username: "u", Password: "p",
	})
	if !IsDomainMembershipError(err, DomainMembershipErrorUnknown) {
		t.Fatalf("missing state must fail with unknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "missing state in payload") {
		t.Errorf("error must mention the missing state, got %q", err.Error())
	}
}

func TestDomainMembershipUnjoin_MissingState(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmOK(t, map[string]any{"already_absent": false, "reboot_scheduled": false}), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, _, err := dm.Unjoin(context.Background(), DomainUnjoinInput{
		Username: "u", Password: "p", WorkgroupName: "WORKGROUP",
	})
	if !IsDomainMembershipError(err, DomainMembershipErrorUnknown) {
		t.Fatalf("missing state must fail with unknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "missing state in payload") {
		t.Errorf("error must mention the missing state, got %q", err.Error())
	}
}

func TestDomainMembershipUnjoin_UnknownKindFallsThrough(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _ := stubDMRun(t, func(_, _ string) (string, string, error) {
		return dmErr(t, "weird_kind", "weird"), "", nil
	})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, _, err := dm.Unjoin(context.Background(), DomainUnjoinInput{
		Username: "u", Password: "p", WorkgroupName: "WORKGROUP",
	})
	if !IsDomainMembershipError(err, DomainMembershipErrorUnknown) {
		t.Errorf("unmapped kind must fall through to unknown, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// AD OU projection + move (#646)
// -----------------------------------------------------------------------------

// TestDomainMembershipRead_ProjectsComputerOU pins the joined-host read:
// CIM state plus a Get-ADComputer projection under @__AdCommon addressed
// by sAMAccountName, deriving ou_path as the parent DN.
func TestDomainMembershipRead_ProjectsComputerOU(t *testing.T) {
	c := newDMTestClient(t)
	restore, gotADScript, _, adCalls := stubDMADRun(t,
		func(_, _ string) (string, string, error) {
			return dmOK(t, fakeDMState("corp.example.com", true)), "", nil
		},
		func(_, _ string) (string, string, error) {
			return dmOK(t, map[string]any{
				"distinguished_name": `CN=WIN01,OU=Sales\, EMEA,DC=corp,DC=example,DC=com`,
			}), "", nil
		})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, err := dm.Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if *adCalls != 1 {
		t.Fatalf("joined read must run exactly one AD projection, got %d", *adCalls)
	}
	for _, want := range []string{
		"Get-ADComputer @__AdCommon -Identity 'WIN01$'",
		"Import-Module ActiveDirectory",
	} {
		if !strings.Contains(*gotADScript, want) {
			t.Errorf("AD script must contain %q:\n%s", want, *gotADScript)
		}
	}
	if st.ComputerDistinguishedName != `CN=WIN01,OU=Sales\, EMEA,DC=corp,DC=example,DC=com` {
		t.Errorf("ComputerDistinguishedName = %q", st.ComputerDistinguishedName)
	}
	if st.OUPath != `OU=Sales\, EMEA,DC=corp,DC=example,DC=com` {
		t.Errorf("OUPath = %q, want parent DN respecting escaped comma", st.OUPath)
	}
	if !st.OUPathKnown {
		t.Error("OUPathKnown must be true after a successful projection")
	}
}

// TestDomainMembershipRead_WorkgroupSkipsAD pins the workgroup carve-out:
// no AD call, no new failure mode without RSAT.
func TestDomainMembershipRead_WorkgroupSkipsAD(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _, adCalls := stubDMADRun(t,
		func(_, _ string) (string, string, error) {
			return dmOK(t, fakeDMState("WORKGROUP", false)), "", nil
		},
		func(_, _ string) (string, string, error) {
			t.Error("workgroup read must not touch the AD path")
			return "", "", errors.New("ad must not be called")
		})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, err := dm.Read(context.Background())
	if err != nil {
		t.Fatalf("workgroup Read must keep working exactly as before: %v", err)
	}
	if *adCalls != 0 || st.OUPathKnown || st.OUPath != "" || st.ComputerDistinguishedName != "" {
		t.Errorf("workgroup read must not project an OU (calls=%d state=%+v)", *adCalls, st)
	}
}

// TestDomainMembershipRead_ADModuleMissingFailsLoud pins C3 at the
// winclient layer: a joined host without the RSAT module fails with the
// typed ad_module_missing kind naming the missing capability.
func TestDomainMembershipRead_ADModuleMissingFailsLoud(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _, _ := stubDMADRun(t,
		func(_, _ string) (string, string, error) {
			return dmOK(t, fakeDMState("corp.example.com", true)), "", nil
		},
		func(_, _ string) (string, string, error) {
			return dmErr(t, "module_missing", "__AD_MODULE_MISSING__: the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) is not installed on this host"), "", nil
		})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, err := dm.Read(context.Background())
	if err == nil {
		t.Fatal("joined read without the AD module must fail, never silently keep a declared ou_path")
	}
	if !IsDomainMembershipError(err, DomainMembershipErrorADModuleMissing) {
		t.Errorf("kind = %v, want ad_module_missing", err)
	}
	if !strings.Contains(err.Error(), "RSAT-AD-PowerShell") {
		t.Errorf("error must name the missing capability: %q", err.Error())
	}
}

// TestDomainMembershipMapADKind pins the operation split of AD kind
// mapping: permission_denied is move_access_denied on move and the
// shared access_denied on read (#646, C6/task 6).
func TestDomainMembershipMapADKind(t *testing.T) {
	cases := []struct {
		adKind string
		op     string
		want   DomainMembershipErrorKind
	}{
		{"module_missing", "read", DomainMembershipErrorADModuleMissing},
		{"module_missing", "move", DomainMembershipErrorADModuleMissing},
		{"not_found", "read", DomainMembershipErrorComputerAccountNotFound},
		{"not_found", "move", DomainMembershipErrorComputerAccountNotFound},
		{"permission_denied", "move", DomainMembershipErrorMoveAccessDenied},
		{"permission_denied", "read", DomainMembershipErrorAccessDenied},
		{"authentication_failed", "move", DomainMembershipErrorBadCredentials},
		{"server_unreachable", "read", DomainMembershipErrorADUnavailable},
		{"invalid_input", "move", DomainMembershipErrorInvalidParameter},
		{"bogus", "move", DomainMembershipErrorUnknown},
	}
	for _, tc := range cases {
		if got := mapDomainMembershipADKind(tc.adKind, tc.op); got != tc.want {
			t.Errorf("mapDomainMembershipADKind(%q,%q) = %q, want %q", tc.adKind, tc.op, got, tc.want)
		}
	}
}

// TestDomainMembershipMove_HappyPath pins the move script shape
// (fresh resolution, Move-ADObject by DN, re-read), the stdin credential
// hygiene and the resolved foundation fallback server.
func TestDomainMembershipMove_HappyPath(t *testing.T) {
	c := newDMTestClient(t)
	restore, gotADScript, gotADStdin, _ := stubDMADRun(t,
		func(_, _ string) (string, string, error) {
			return "", "", errors.New("CIM path must not be used by move")
		},
		func(_, _ string) (string, string, error) {
			return dmOK(t, map[string]any{
				"distinguished_name": "CN=WIN01,OU=New,DC=corp,DC=example,DC=com",
			}), "", nil
		})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, err := dm.MoveComputerAccount(context.Background(), DomainComputerMoveInput{
		ComputerName: "WIN01",
		TargetOUPath: "OU=New,DC=corp,DC=example,DC=com",
		Username:     `CORP\joiner`,
		Password:     "move-secret",
	})
	if err != nil {
		t.Fatalf("MoveComputerAccount: %v", err)
	}
	for _, want := range []string{
		"Get-ADComputer @__AdCommon -Identity 'WIN01$'",
		"Move-ADObject @__AdCommon -Identity $__c.DistinguishedName -TargetPath 'OU=New,DC=corp,DC=example,DC=com'",
	} {
		if !strings.Contains(*gotADScript, want) {
			t.Errorf("move script must contain %q:\n%s", want, *gotADScript)
		}
	}
	if strings.Contains(*gotADScript, "move-secret") {
		t.Error("move password must never appear in the script body")
	}
	if *gotADStdin != "move-secret" {
		t.Errorf("move password must travel on stdin, got %q", *gotADStdin)
	}
	if st == nil || st.OUPath != "OU=New,DC=corp,DC=example,DC=com" || !st.OUPathKnown {
		t.Errorf("post-move state = %+v, want observed new OU", st)
	}
	if st.ComputerDistinguishedName != "CN=WIN01,OU=New,DC=corp,DC=example,DC=com" {
		t.Errorf("post-move DN = %q", st.ComputerDistinguishedName)
	}
}

// TestDomainMembershipMove_PermissionDeniedKind pins task 6: a denied
// move is distinguishable from join failures by its typed kind.
func TestDomainMembershipMove_PermissionDeniedKind(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _, _ := stubDMADRun(t,
		func(_, _ string) (string, string, error) { return "", "", errors.New("unused") },
		func(_, _ string) (string, string, error) {
			return dmErr(t, "permission_denied", "Access is denied"), "", nil
		})
	defer restore()

	dm := NewDomainMembershipClient(c)
	_, err := dm.MoveComputerAccount(context.Background(), DomainComputerMoveInput{
		ComputerName: "WIN01", TargetOUPath: "OU=New,DC=corp,DC=com",
	})
	if !IsDomainMembershipError(err, DomainMembershipErrorMoveAccessDenied) {
		t.Errorf("denied move kind = %v, want move_access_denied", err)
	}
	if errors.Is(err, ErrDomainMembershipAccessDenied) {
		t.Error("move_access_denied must not match the join access_denied sentinel")
	}
}

// TestDomainMembershipMove_Validation pins the empty-input guards: no
// script runs for an empty identity/target or a line-break password.
func TestDomainMembershipMove_Validation(t *testing.T) {
	c := newDMTestClient(t)
	restore, _, _, adCalls := stubDMADRun(t,
		func(_, _ string) (string, string, error) { return "", "", errors.New("unused") },
		func(_, _ string) (string, string, error) { return "", "", errors.New("must not run") })
	defer restore()

	dm := NewDomainMembershipClient(c)
	for _, in := range []DomainComputerMoveInput{
		{ComputerName: "", TargetOUPath: "OU=X,DC=corp,DC=com"},
		{ComputerName: "WIN01", TargetOUPath: ""},
		{ComputerName: "WIN01", TargetOUPath: "OU=X,DC=corp,DC=com", Username: "u", Password: "bad\npw"},
	} {
		if _, err := dm.MoveComputerAccount(context.Background(), in); !IsDomainMembershipError(err, DomainMembershipErrorInvalidParameter) {
			t.Errorf("input %+v: err = %v, want invalid_parameter", in, err)
		}
	}
	if *adCalls != 0 {
		t.Errorf("validation failures must not reach the AD transport (calls=%d)", *adCalls)
	}
}

// TestDomainMembershipRead_ADFailureKinds pins the remaining joined-host
// read failure cells end-to-end through the AD envelope (#646, C3):
// each foundation remote kind maps to its typed DomainMembership kind
// on the "read" operation — permission_denied in particular must stay
// the shared access_denied, never move_access_denied (the operation
// split is pinned here at the integration layer, complementing the
// direct mapDomainMembershipADKind table).
func TestDomainMembershipRead_ADFailureKinds(t *testing.T) {
	cases := []struct {
		name     string
		remote   string
		want     DomainMembershipErrorKind
		notKind  DomainMembershipErrorKind
		contains string
	}{
		{"server unreachable", "server_unreachable", DomainMembershipErrorADUnavailable, "", "could not be contacted"},
		{"computer not found", "not_found", DomainMembershipErrorComputerAccountNotFound, "", "not found in Active Directory"},
		{"permission denied stays read access_denied", "permission_denied", DomainMembershipErrorAccessDenied, DomainMembershipErrorMoveAccessDenied, "read computer accounts"},
		{"authentication failed", "authentication_failed", DomainMembershipErrorBadCredentials, "", "rejected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newDMTestClient(t)
			restore, _, _, _ := stubDMADRun(t,
				func(_, _ string) (string, string, error) {
					return dmOK(t, fakeDMState("corp.example.com", true)), "", nil
				},
				func(_, _ string) (string, string, error) {
					return dmErr(t, tc.remote, "simulated AD failure"), "", nil
				})
			defer restore()

			dm := NewDomainMembershipClient(c)
			_, err := dm.Read(context.Background())
			if err == nil {
				t.Fatal("joined read with a failing AD projection must error, never report an empty OU")
			}
			if !IsDomainMembershipError(err, tc.want) {
				t.Errorf("kind = %v, want %s", err, tc.want)
			}
			if tc.notKind != "" && IsDomainMembershipError(err, tc.notKind) {
				t.Errorf("read failure must not classify as %s: %v", tc.notKind, err)
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Errorf("error must carry the operator hint %q: %q", tc.contains, err.Error())
			}
		})
	}
}

// TestDomainMembershipRead_ADMalformedPayload pins the malformed-host
// cells of the projection: an AD answer with no distinguished_name, or
// a parentless (single-RDN) DN, fails loud as unknown instead of
// projecting an empty ou_path for a joined host.
func TestDomainMembershipRead_ADMalformedPayload(t *testing.T) {
	cases := []struct {
		name     string
		payload  map[string]any
		contains string
	}{
		{"missing distinguished_name", map[string]any{}, "missing its distinguished_name"},
		{"parentless DN", map[string]any{"distinguished_name": "DC=com"}, "has no parent OU/container"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newDMTestClient(t)
			restore, _, _, _ := stubDMADRun(t,
				func(_, _ string) (string, string, error) {
					return dmOK(t, fakeDMState("corp.example.com", true)), "", nil
				},
				func(_, _ string) (string, string, error) {
					return dmOK(t, tc.payload), "", nil
				})
			defer restore()

			dm := NewDomainMembershipClient(c)
			_, err := dm.Read(context.Background())
			if !IsDomainMembershipError(err, DomainMembershipErrorUnknown) {
				t.Fatalf("malformed AD payload must fail as unknown, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Errorf("error must mention %q: %q", tc.contains, err.Error())
			}
		})
	}
}

// TestDomainMembershipMove_ADFailureKinds pins the remaining move
// failure cells end-to-end: module missing, computer not found and DC
// unreachable on the "move" operation surface their typed kinds (not
// the join-phase kinds).
func TestDomainMembershipMove_ADFailureKinds(t *testing.T) {
	cases := []struct {
		name   string
		remote string
		want   DomainMembershipErrorKind
	}{
		{"module missing", "module_missing", DomainMembershipErrorADModuleMissing},
		{"computer not found", "not_found", DomainMembershipErrorComputerAccountNotFound},
		{"server unreachable", "server_unreachable", DomainMembershipErrorADUnavailable},
		{"authentication failed", "authentication_failed", DomainMembershipErrorBadCredentials},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newDMTestClient(t)
			restore, _, _, _ := stubDMADRun(t,
				func(_, _ string) (string, string, error) { return "", "", errors.New("unused") },
				func(_, _ string) (string, string, error) {
					return dmErr(t, tc.remote, "simulated AD failure"), "", nil
				})
			defer restore()

			dm := NewDomainMembershipClient(c)
			_, err := dm.MoveComputerAccount(context.Background(), DomainComputerMoveInput{
				ComputerName: "WIN01", TargetOUPath: "OU=New,DC=corp,DC=com",
			})
			if !IsDomainMembershipError(err, tc.want) {
				t.Errorf("kind = %v, want %s", err, tc.want)
			}
		})
	}
}

// TestDomainMembershipResolveADConfig_Precedence pins the move
// credential/server resolution (#646): an explicit join credential
// wins (with the foundation server, else the resource server pin, as
// the -Server value); without one the foundation settings are used
// as-is with the resource server only as a fallback pin.
func TestDomainMembershipResolveADConfig_Precedence(t *testing.T) {
	cases := []struct {
		name       string
		foundation ActiveDirectoryConfig
		in         DomainComputerMoveInput
		want       ActiveDirectoryConfig
	}{
		{
			name:       "explicit credential with foundation server",
			foundation: ActiveDirectoryConfig{Server: "dc.foundation.local", Username: "foundation-user", Password: "foundation-pw"},
			in:         DomainComputerMoveInput{Server: "dc.resource.local", Username: "joiner@corp.local", Password: "joiner-pw"},
			want:       ActiveDirectoryConfig{Server: "dc.foundation.local", Username: "joiner@corp.local", Password: "joiner-pw"},
		},
		{
			name:       "explicit credential falls back to resource server pin",
			foundation: ActiveDirectoryConfig{Username: "foundation-user", Password: "foundation-pw"},
			in:         DomainComputerMoveInput{Server: "dc.resource.local", Username: "joiner@corp.local", Password: "joiner-pw"},
			want:       ActiveDirectoryConfig{Server: "dc.resource.local", Username: "joiner@corp.local", Password: "joiner-pw"},
		},
		{
			name:       "explicit credential with no server anywhere",
			foundation: ActiveDirectoryConfig{},
			in:         DomainComputerMoveInput{Username: "joiner@corp.local", Password: "joiner-pw"},
			want:       ActiveDirectoryConfig{Username: "joiner@corp.local", Password: "joiner-pw"},
		},
		{
			name:       "foundation as-is when no explicit credential",
			foundation: ActiveDirectoryConfig{Server: "dc.foundation.local", Username: "foundation-user", Password: "foundation-pw"},
			in:         DomainComputerMoveInput{Server: "dc.resource.local"},
			want:       ActiveDirectoryConfig{Server: "dc.foundation.local", Username: "foundation-user", Password: "foundation-pw"},
		},
		{
			name:       "foundation credential with resource server pin fallback",
			foundation: ActiveDirectoryConfig{Username: "foundation-user", Password: "foundation-pw"},
			in:         DomainComputerMoveInput{Server: "dc.resource.local"},
			want:       ActiveDirectoryConfig{Server: "dc.resource.local", Username: "foundation-user", Password: "foundation-pw"},
		},
		{
			name:       "nothing configured anywhere",
			foundation: ActiveDirectoryConfig{},
			in:         DomainComputerMoveInput{},
			want:       ActiveDirectoryConfig{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newDMTestClient(t)
			c.cfg.ActiveDirectory = tc.foundation
			dm := NewDomainMembershipClient(c)
			if got := dm.resolveDomainMembershipADConfig(tc.in); got != tc.want {
				t.Errorf("resolved config = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestDomainMembershipMove_FoundationFallbackCredential pins the
// no-explicit-credential move end-to-end: the foundation server wins
// over the resource pin, the foundation password travels on stdin
// (never in the script), and the post-move DN is projected.
func TestDomainMembershipMove_FoundationFallbackCredential(t *testing.T) {
	c := newDMTestClient(t)
	c.cfg.ActiveDirectory = ActiveDirectoryConfig{
		Server:   "dc.foundation.local",
		Username: "foundation@corp.local",
		Password: "foundation-pw",
	}
	restore, gotADScript, gotADStdin, _ := stubDMADRun(t,
		func(_, _ string) (string, string, error) {
			return "", "", errors.New("CIM path must not be used by move")
		},
		func(_, _ string) (string, string, error) {
			return dmOK(t, map[string]any{
				"distinguished_name": "CN=WIN01,OU=New,DC=corp,DC=example,DC=com",
			}), "", nil
		})
	defer restore()

	dm := NewDomainMembershipClient(c)
	st, err := dm.MoveComputerAccount(context.Background(), DomainComputerMoveInput{
		ComputerName: "WIN01",
		TargetOUPath: "OU=New,DC=corp,DC=example,DC=com",
		Server:       "dc.resource.local", // must lose to the foundation server
	})
	if err != nil {
		t.Fatalf("MoveComputerAccount: %v", err)
	}
	if !strings.Contains(*gotADScript, "$__AdServer = 'dc.foundation.local'") {
		t.Errorf("move script must pin the foundation server:\n%s", *gotADScript)
	}
	if strings.Contains(*gotADScript, "dc.resource.local") {
		t.Error("resource server pin must not override the foundation server")
	}
	if strings.Contains(*gotADScript, "foundation-pw") {
		t.Error("foundation password must never appear in the script body")
	}
	if *gotADStdin != "foundation-pw" {
		t.Errorf("foundation password must travel on stdin, got %q", *gotADStdin)
	}
	if st == nil || st.OUPath != "OU=New,DC=corp,DC=example,DC=com" || !st.OUPathKnown {
		t.Errorf("post-move state = %+v, want observed new OU", st)
	}
}
