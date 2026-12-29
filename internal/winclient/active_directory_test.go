// Package winclient — unit tests for the Active Directory foundation
// (issue #531): configuration validation, environment resolution,
// prelude rendering (password never in the script), error mapping
// and the Ping probe with a stubbed runner.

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

// adTestPassword is a sentinel that must never appear in a rendered
// script, error message or log-shaped string.
const adTestPassword = "S3cr3t!sentinel-password"

func clearADTestEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		EnvHost, EnvPort, EnvUsername, EnvPassword, EnvPrivateKey,
		EnvPrivateKeyPath, EnvPrivateKeyPassphrase, EnvUseAgent,
		EnvKnownHosts, EnvHostKey, EnvInsecureIgnoreHostKey,
		EnvTimeout, EnvMaxSessions,
		EnvActiveDirectoryServer, EnvActiveDirectoryUsername,
		EnvActiveDirectoryPassword,
	} {
		t.Setenv(k, "")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
}

func newADTestClient(t *testing.T, adCfg ActiveDirectoryConfig) *ActiveDirectoryClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "winev01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
		ActiveDirectory:       adCfg,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewActiveDirectoryClient(c)
}

func stubADRun(fn func(ctx context.Context, c *Client, script, stdin string) (string, string, error)) func() {
	prev := runActiveDirectoryPowerShell
	runActiveDirectoryPowerShell = fn
	return func() { runActiveDirectoryPowerShell = prev }
}

func adOKEnvelope(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("adOKEnvelope marshal: %v", err)
	}
	return string(b) + "\n"
}

func adErrEnvelope(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok": false, "kind": kind, "message": msg, "context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("adErrEnvelope marshal: %v", err)
	}
	return string(b) + "\n"
}

func TestActiveDirectoryConfigValidate(t *testing.T) {
	cases := []struct {
		name    string
		cfg     ActiveDirectoryConfig
		wantErr bool
	}{
		{"empty", ActiveDirectoryConfig{}, false},
		{"server only", ActiveDirectoryConfig{Server: "dc01.example.test"}, false},
		{"credential pair", ActiveDirectoryConfig{Username: "EXAMPLE\\svc", Password: "x"}, false},
		{"server and pair", ActiveDirectoryConfig{Server: "dc01", Username: "EXAMPLE\\svc", Password: "x"}, false},
		{"username only", ActiveDirectoryConfig{Username: "EXAMPLE\\svc"}, true},
		{"password only", ActiveDirectoryConfig{Password: "x"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			if err != nil && strings.Contains(err.Error(), adTestPassword) {
				t.Errorf("validation error leaks password material: %v", err)
			}
		})
	}
}

func TestActiveDirectoryConfigConfigured(t *testing.T) {
	if (ActiveDirectoryConfig{}).Configured() {
		t.Error("empty config reports configured")
	}
	if !(ActiveDirectoryConfig{Server: "dc01"}).Configured() {
		t.Error("server-only config not reported configured")
	}
}

func TestNewRejectsPartialActiveDirectoryCredential(t *testing.T) {
	_, err := New(Config{
		Host:                  "winev01",
		Username:              "u",
		InsecureIgnoreHostKey: BoolPtr(true),
		ActiveDirectory:       ActiveDirectoryConfig{Username: "EXAMPLE\\svc"},
	})
	if err == nil {
		t.Fatal("New with username-only AD config succeeded, want error")
	}
	if !strings.Contains(err.Error(), "active_directory") {
		t.Errorf("error %q does not name active_directory", err)
	}
}

func TestResolveFromEnvActiveDirectory(t *testing.T) {
	t.Run("applies all three from env", func(t *testing.T) {
		clearADTestEnv(t)
		t.Setenv(EnvActiveDirectoryServer, "dc02.example.test")
		t.Setenv(EnvActiveDirectoryUsername, "EXAMPLE\\svc-env")
		t.Setenv(EnvActiveDirectoryPassword, adTestPassword)
		var cfg Config
		if err := ResolveFromEnv(&cfg, nil); err != nil {
			t.Fatalf("ResolveFromEnv: %v", err)
		}
		want := ActiveDirectoryConfig{Server: "dc02.example.test", Username: "EXAMPLE\\svc-env", Password: adTestPassword}
		if cfg.ActiveDirectory != want {
			t.Errorf("ActiveDirectory = %+v, want %+v", cfg.ActiveDirectory, want)
		}
	})

	t.Run("explicit block attributes block env fallback", func(t *testing.T) {
		clearADTestEnv(t)
		t.Setenv(EnvActiveDirectoryServer, "dc02.example.test")
		t.Setenv(EnvActiveDirectoryUsername, "EXAMPLE\\svc-env")
		t.Setenv(EnvActiveDirectoryPassword, adTestPassword)
		var cfg Config
		explicit := map[string]bool{
			"active_directory.server":   true,
			"active_directory.username": true,
			"active_directory.password": true,
		}
		if err := ResolveFromEnv(&cfg, explicit); err != nil {
			t.Fatalf("ResolveFromEnv: %v", err)
		}
		if cfg.ActiveDirectory != (ActiveDirectoryConfig{}) {
			t.Errorf("explicit-empty block inherited env: %+v (password redacted check)", cfg.ActiveDirectory)
			if cfg.ActiveDirectory.Password != "" {
				t.Error("password inherited from env despite explicit block attribute")
			}
		}
	})

	t.Run("seeded HCL values win over env", func(t *testing.T) {
		clearADTestEnv(t)
		t.Setenv(EnvActiveDirectoryServer, "dc-env.example.test")
		cfg := Config{ActiveDirectory: ActiveDirectoryConfig{Server: "dc-hcl.example.test"}}
		if err := ResolveFromEnv(&cfg, nil); err != nil {
			t.Fatalf("ResolveFromEnv: %v", err)
		}
		if cfg.ActiveDirectory.Server != "dc-hcl.example.test" {
			t.Errorf("Server = %q, want HCL value", cfg.ActiveDirectory.Server)
		}
	})
}

func TestBuildActiveDirectoryHeaderWithCredential(t *testing.T) {
	cfg := ActiveDirectoryConfig{
		Server:   "dc01.example.test",
		Username: "EXAMPLE\\svc-terraform",
		Password: adTestPassword,
	}
	header := buildActiveDirectoryHeader(cfg)

	for _, want := range []string{
		"function Classify-ActiveDirectory",
		"$__AdServer = 'dc01.example.test'",
		"[Console]::In.ReadLine()",
		"ConvertTo-SecureString",
		"PSCredential('EXAMPLE\\svc-terraform'",
		"$__AdCommon['Server'] = $__AdServer",
		"$__AdCommon['Credential'] = $__AdCredential",
		// Live-verified wording for a rejected second-hop credential
		// (LAB 203 -> LAB-AD-01, wrong password, 2026-12-26).
		"rejected the client credentials",
	} {
		if !strings.Contains(header, want) {
			t.Errorf("header missing %q", want)
		}
	}
	if strings.Contains(header, adTestPassword) {
		t.Error("header contains the AD password plaintext")
	}

	full := buildActiveDirectoryScript(cfg, psActiveDirectoryPingBody)
	if strings.Contains(full, adTestPassword) {
		t.Error("full script contains the AD password plaintext")
	}
	for _, want := range []string{
		"Get-Module -ListAvailable -Name 'ActiveDirectory'",
		adModuleMissingMarker,
		"Import-Module ActiveDirectory",
		"Get-ADDomain @__AdCommon",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("full script missing %q", want)
		}
	}
}

func TestBuildActiveDirectoryHeaderWithoutCredential(t *testing.T) {
	header := buildActiveDirectoryHeader(ActiveDirectoryConfig{})
	for _, want := range []string{
		"$__AdServer = $null",
		"$__AdCredential = $null",
	} {
		if !strings.Contains(header, want) {
			t.Errorf("header missing %q", want)
		}
	}
	if strings.Contains(header, "[Console]::In.ReadLine()") {
		t.Error("no-credential header still reads a password from stdin")
	}
	if strings.Contains(header, "PSCredential") {
		t.Error("no-credential header still builds a PSCredential")
	}
}

func TestMapActiveDirectoryKind(t *testing.T) {
	cases := map[string]ActiveDirectoryErrorKind{
		"not_found":             ActiveDirectoryErrorNotFound,
		"already_exists":        ActiveDirectoryErrorAlreadyExists,
		"permission_denied":     ActiveDirectoryErrorPermission,
		"server_unreachable":    ActiveDirectoryErrorServerUnreachable,
		"authentication_failed": ActiveDirectoryErrorAuthentication,
		"invalid_input":         ActiveDirectoryErrorInvalidInput,
		"module_missing":        ActiveDirectoryErrorModuleMissing,
		"unknown":               ActiveDirectoryErrorUnknown,
		"":                      ActiveDirectoryErrorUnknown,
		"totally_unknown":       ActiveDirectoryErrorUnknown,
	}
	for in, want := range cases {
		if got := mapActiveDirectoryKind(in); got != want {
			t.Errorf("mapActiveDirectoryKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestActiveDirectoryClassify_AcceptableRangeIsInvalidInput pins F10
// (run 2612270041): AD rejects an over-rangeUpper attribute value
// (live-verified title >128, description >1024, UPN >1024 on
// LAB-AD-01) with "A value for the attribute was not in the
// acceptable range of values". Before the fix no classifier row
// matched that text, so it surfaced as Kind=unknown. The
// "acceptable range" motif now lives in the invalid_input row,
// which is deliberately LAST (Classify-ByPatterns is
// first-match-wins): it cannot shadow module_missing,
// authentication_failed, server_unreachable, already_exists,
// permission_denied or not_found. The Go-side mirror below extracts
// the shipped rows in order and replays first-match-wins, so both
// the new mapping and the unchanged earlier kinds are pinned
// against the exact script text.
// adClassifyRow is one row of the PowerShell Classify-ActiveDirectory
// table, mirrored in Go for unit tests (see extractADClassifyRows).
type adClassifyRow struct {
	pattern string
	kind    string
	re      *regexp.Regexp
}

// extractADClassifyRows parses the shipped psActiveDirectoryClassify
// rows in order and compiles each pattern the way PowerShell's
// -match does (case-insensitive), so tests replay first-match-wins
// against the exact script text instead of a copied table.
func extractADClassifyRows(t *testing.T) []adClassifyRow {
	t.Helper()
	rowRe := regexp.MustCompile(`@\('([^']*)',\s*'([^']*)'\)`)
	var rows []adClassifyRow
	for _, m := range rowRe.FindAllStringSubmatch(psActiveDirectoryClassify, -1) {
		rows = append(rows, adClassifyRow{
			pattern: m[1],
			kind:    m[2],
			re:      regexp.MustCompile("(?i)" + m[1]),
		})
	}
	if len(rows) == 0 {
		t.Fatal("no classifier rows extracted from psActiveDirectoryClassify")
	}
	return rows
}

// classifyADMessage replays Classify-ByPatterns first-match-wins over
// the extracted rows, returning "unknown" when no row matches.
func classifyADMessage(rows []adClassifyRow, msg string) string {
	for _, r := range rows {
		if r.re.MatchString(msg) {
			return r.kind
		}
	}
	return "unknown"
}

func TestActiveDirectoryClassify_AcceptableRangeIsInvalidInput(t *testing.T) {
	rows := extractADClassifyRows(t)
	// The invalid_input row must be last: that ordering is what keeps
	// the generic "acceptable range" motif from shadowing specific kinds.
	last := rows[len(rows)-1]
	if last.kind != "invalid_input" {
		t.Fatalf("last classifier row kind = %q, want invalid_input (rows: %+v)", last.kind, rows)
	}
	if !strings.Contains(last.pattern, "acceptable range") {
		t.Fatalf("invalid_input pattern %q must carry the F10 'acceptable range' motif", last.pattern)
	}

	classify := func(msg string) string { return classifyADMessage(rows, msg) }

	verbatim := "A value for the attribute was not in the acceptable range of values"
	if got := classify(verbatim); got != "invalid_input" {
		t.Errorf("verbatim range rejection classified as %q, want invalid_input", got)
	}
	// No earlier row may claim the verbatim text: before the fix it
	// was unknown, and the new motif must only be reached by falling
	// through every specific kind.
	for _, r := range rows[:len(rows)-1] {
		if r.re.MatchString(verbatim) {
			t.Errorf("earlier row %q (%s) must not match the verbatim range rejection", r.pattern, r.kind)
		}
	}

	// Non-regression corpus: canonical texts for the earlier kinds
	// (and the pre-existing invalid_input motifs) keep their kinds.
	corpus := map[string]string{
		adModuleMissingMarker:                              "module_missing",
		"Logon failure: unknown user name or bad password": "authentication_failed",
		"The server is not operational":                    "server_unreachable",
		"The specified user account already exists":        "already_exists",
		"Access is denied":                                 "permission_denied",
		"Cannot find an object with identity":              "not_found",
		"The name is too long":                             "invalid_input",
		verbatim:                                           "invalid_input",
	}
	for msg, want := range corpus {
		if got := classify(msg); got != want {
			t.Errorf("classify(%q) = %q, want %q", msg, got, want)
		}
	}
}

// TestActiveDirectoryClassify_TableDriven pins every
// Classify-ActiveDirectory row against at least one positive and one
// near-miss message (issue #630, criteria C1-C4).
//
// The regression being pinned: the authentication_failed row carried
// a bare, unanchored `1326` alternative, so any message containing
// that digit sequence — an identity such as CN=svc-13260, a longer
// digit string such as 21326, or a host name such as dc1326 — was
// claimed as authentication_failed before the not_found row could
// see it (first-match-wins). The neighbouring server_unreachable
// motifs `error 1355` / `error 1753` likewise lacked a trailing
// boundary, so 13550 / 17530 claimed server_unreachable. Genuine
// logon failures must still match: the wording, a standalone 1326
// token (Win32 error 1326, "(1326)"), and 0x8007052e.
//
// row is the kind under test; want is the kind the whole table must
// return. For a near-miss, want differs from row (a later row wins,
// or unknown when nothing matches), and the test asserts that.
func TestActiveDirectoryClassify_TableDriven(t *testing.T) {
	rows := extractADClassifyRows(t)

	wantOrder := []string{
		"module_missing",
		"authentication_failed",
		"server_unreachable",
		"already_exists",
		"permission_denied",
		"not_found",
		"invalid_input",
	}
	if len(rows) != len(wantOrder) {
		t.Fatalf("classifier row count = %d, want %d (%v)", len(rows), len(wantOrder), rows)
	}
	byKind := make(map[string]adClassifyRow, len(rows))
	for i, r := range rows {
		if r.kind != wantOrder[i] {
			t.Fatalf("classifier row %d kind = %q, want %q (order is load-bearing)", i, r.kind, wantOrder[i])
		}
		byKind[r.kind] = r
	}
	// Literal anchoring pins (#630): standalone-token 1326, trailing
	// boundaries on the 1355/1753 error forms, hex form kept.
	if p := byKind["authentication_failed"].pattern; !strings.Contains(p, `\b1326\b`) || !strings.Contains(p, "0x8007052e") {
		t.Errorf("authentication_failed pattern %q must carry \\b1326\\b and keep 0x8007052e", p)
	}
	if p := byKind["server_unreachable"].pattern; !strings.Contains(p, `error 1355\b`) || !strings.Contains(p, `error 1753\b`) {
		t.Errorf("server_unreachable pattern %q must carry trailing-boundary error 1355\\b / error 1753\\b", p)
	}

	type adClassifyCase struct {
		name     string
		row      string
		nearMiss bool
		msg      string
		want     string
	}
	cases := []adClassifyCase{
		// module_missing
		{name: "module_missing/positive-marker", row: "module_missing", msg: adModuleMissingMarker + ": the ActiveDirectory PowerShell module is not installed", want: "module_missing"},
		{name: "module_missing/near-miss-truncated-marker", row: "module_missing", nearMiss: true, msg: "__AD_MODULE_MISSING: the ActiveDirectory PowerShell module is not installed", want: "unknown"},

		// authentication_failed — positives (C3)
		{name: "authentication_failed/positive-logon-failure-wording", row: "authentication_failed", msg: "Logon failure: unknown user name or bad password", want: "authentication_failed"},
		{name: "authentication_failed/positive-standalone-1326-parenthesised", row: "authentication_failed", msg: "Logon failure (1326)", want: "authentication_failed"},
		{name: "authentication_failed/positive-win32-error-1326", row: "authentication_failed", msg: "Win32 error 1326", want: "authentication_failed"},
		{name: "authentication_failed/positive-error-1326", row: "authentication_failed", msg: "error 1326: unknown user name or bad password", want: "authentication_failed"},
		{name: "authentication_failed/positive-hex-0x8007052e", row: "authentication_failed", msg: "Win32 error 0x8007052e", want: "authentication_failed"},
		{name: "authentication_failed/positive-rejected-credentials", row: "authentication_failed", msg: "The server rejected the client credentials", want: "authentication_failed"},

		// authentication_failed — near-misses (C1, C2): 1326 embedded
		// in a longer digit string, an identity or a host name must
		// fall through to the correct later row (or unknown).
		{name: "authentication_failed/near-miss-c1-identity-svc-13260", row: "authentication_failed", nearMiss: true, msg: "Cannot find an object with identity: CN=svc-13260", want: "not_found"},
		{name: "authentication_failed/near-miss-embedded-leading-digit-21326", row: "authentication_failed", nearMiss: true, msg: "Cannot find an object with identity: CN=svc-21326", want: "not_found"},
		{name: "authentication_failed/near-miss-embedded-in-hostname-dc1326", row: "authentication_failed", nearMiss: true, msg: "Cannot find an object with identity: CN=dc1326,CN=Servers,DC=lab,DC=priv", want: "not_found"},
		{name: "authentication_failed/near-miss-hostname-dc1326-lab", row: "authentication_failed", nearMiss: true, msg: "No such object: dc1326.lab.priv", want: "not_found"},
		{name: "authentication_failed/near-miss-win32-error-13260", row: "authentication_failed", nearMiss: true, msg: "Win32 error 13260", want: "unknown"},
		{name: "authentication_failed/near-miss-trailing-letter-1326x", row: "authentication_failed", nearMiss: true, msg: "error 1326x", want: "unknown"},
		{name: "authentication_failed/near-miss-hex-0x8007052f", row: "authentication_failed", nearMiss: true, msg: "Win32 error 0x8007052f", want: "unknown"},

		// server_unreachable — positives
		{name: "server_unreachable/positive-not-operational", row: "server_unreachable", msg: "The server is not operational", want: "server_unreachable"},
		{name: "server_unreachable/positive-unable-to-contact", row: "server_unreachable", msg: "Unable to contact the domain controller", want: "server_unreachable"},
		{name: "server_unreachable/positive-error-1355", row: "server_unreachable", msg: "Win32 error 1355", want: "server_unreachable"},
		{name: "server_unreachable/positive-error-1753", row: "server_unreachable", msg: "error 1753", want: "server_unreachable"},
		{name: "server_unreachable/positive-hex-0x8007054b", row: "server_unreachable", msg: "The RPC request failed (0x8007054b)", want: "server_unreachable"},

		// server_unreachable — near-misses: trailing-boundary forms
		// and the bare "operational" wording must not claim the row.
		{name: "server_unreachable/near-miss-error-13550", row: "server_unreachable", nearMiss: true, msg: "Win32 error 13550", want: "unknown"},
		{name: "server_unreachable/near-miss-error-17530", row: "server_unreachable", nearMiss: true, msg: "error 17530", want: "unknown"},
		{name: "server_unreachable/near-miss-error-1355x", row: "server_unreachable", nearMiss: true, msg: "error 1355x", want: "unknown"},
		{name: "server_unreachable/near-miss-operational-without-not", row: "server_unreachable", nearMiss: true, msg: "The server is operational", want: "unknown"},

		// already_exists
		{name: "already_exists/positive-already-exists", row: "already_exists", msg: "The specified user account already exists", want: "already_exists"},
		{name: "already_exists/positive-already-in-use", row: "already_exists", msg: "The name is already in use", want: "already_exists"},
		{name: "already_exists/near-miss-already-exist-singular", row: "already_exists", nearMiss: true, msg: "The specified account already exist", want: "unknown"},

		// permission_denied
		{name: "permission_denied/positive-access-is-denied", row: "permission_denied", msg: "Access is denied", want: "permission_denied"},
		{name: "permission_denied/positive-win32-error-5", row: "permission_denied", msg: "Win32 error 5", want: "permission_denied"},
		{name: "permission_denied/positive-error-5", row: "permission_denied", msg: "error 5", want: "permission_denied"},
		{name: "permission_denied/near-miss-win32-error-50", row: "permission_denied", nearMiss: true, msg: "Win32 error 50", want: "unknown"},
		{name: "permission_denied/near-miss-access-was-denied", row: "permission_denied", nearMiss: true, msg: "Access was denied by the server yesterday", want: "unknown"},

		// not_found
		{name: "not_found/positive-cannot-find-an-object", row: "not_found", msg: "Cannot find an object with identity: CN=svc-tfacc-throwaway,CN=Users,DC=lab,DC=priv", want: "not_found"},
		{name: "not_found/positive-does-not-exist", row: "not_found", msg: "The specified object does not exist", want: "not_found"},
		{name: "not_found/near-miss-cannot-locate-an-object", row: "not_found", nearMiss: true, msg: "Cannot locate an object with identity: CN=svc-tfacc-throwaway", want: "unknown"},

		// invalid_input
		{name: "invalid_input/positive-acceptable-range", row: "invalid_input", msg: "A value for the attribute was not in the acceptable range of values", want: "invalid_input"},
		{name: "invalid_input/positive-too-long", row: "invalid_input", msg: "The name is too long", want: "invalid_input"},
		{name: "invalid_input/near-miss-acceptable-rang-truncated", row: "invalid_input", nearMiss: true, msg: "A value was not in the acceptable rang of values", want: "unknown"},
		{name: "invalid_input/near-miss-parameter-is-full", row: "invalid_input", nearMiss: true, msg: "The parameter is full", want: "unknown"},
	}

	positiveSeen := make(map[string]bool, len(wantOrder))
	nearMissSeen := make(map[string]bool, len(wantOrder))
	for _, tc := range cases {
		if tc.nearMiss {
			nearMissSeen[tc.row] = true
		} else {
			positiveSeen[tc.row] = true
		}
		t.Run(tc.name, func(t *testing.T) {
			got := classifyADMessage(rows, tc.msg)
			if tc.nearMiss && got == tc.row {
				t.Errorf("near-miss for row %q classified as %q, want %q (message: %q)", tc.row, got, tc.want, tc.msg)
			}
			if got != tc.want {
				t.Errorf("classify(%q) = %q, want %q", tc.msg, got, tc.want)
			}
		})
	}
	// C4 coverage gate: every row needs at least one positive and
	// one near-miss case above, so a dropped case cannot quietly
	// unpin a row.
	for _, kind := range wantOrder {
		if !positiveSeen[kind] {
			t.Errorf("no positive case pinning classifier row %q", kind)
		}
		if !nearMissSeen[kind] {
			t.Errorf("no near-miss case pinning classifier row %q", kind)
		}
	}
}

func TestActiveDirectoryErrorSentinels(t *testing.T) {
	err := NewActiveDirectoryError(ActiveDirectoryErrorNotFound, "no such object", nil, nil)
	if !errors.Is(err, ErrActiveDirectoryNotFound) {
		t.Error("errors.Is(err, ErrActiveDirectoryNotFound) = false")
	}
	if errors.Is(err, ErrActiveDirectoryPermission) {
		t.Error("errors.Is(err, ErrActiveDirectoryPermission) = true, want false")
	}
	if !IsActiveDirectoryError(err, ActiveDirectoryErrorNotFound) {
		t.Error("IsActiveDirectoryError = false")
	}
	if !strings.Contains(err.Error(), "active_directory [not_found]: no such object") {
		t.Errorf("Error() = %q", err.Error())
	}
}

func TestActiveDirectoryPingSuccess(t *testing.T) {
	adCfg := ActiveDirectoryConfig{
		Server:   "dc01.example.test",
		Username: "EXAMPLE\\svc-terraform",
		Password: adTestPassword,
	}
	impl := newADTestClient(t, adCfg)

	var gotScript, gotStdin string
	defer stubADRun(func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
		gotScript, gotStdin = script, stdin
		return adOKEnvelope(t, map[string]any{
			"domain_name":        "LAB",
			"dns_root":           "lab.priv",
			"distinguished_name": "DC=lab,DC=priv",
			"netbios_name":       "LAB",
			"forest":             "lab.priv",
			"pdc_emulator":       "WIN-PNDCUTT3A5V.lab.priv",
		}), "", nil
	})()

	info, err := impl.Ping(t.Context())
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if info.DomainName != "LAB" || info.DNSRoot != "lab.priv" || info.DistinguishedName != "DC=lab,DC=priv" || info.PDCEmulator == "" {
		t.Errorf("Ping info = %+v", info)
	}
	if gotStdin != adTestPassword {
		t.Error("Ping did not stream the AD password on stdin")
	}
	if strings.Contains(gotScript, adTestPassword) {
		t.Error("Ping script contains the AD password plaintext")
	}
	if !strings.Contains(gotScript, "[Console]::In.ReadLine()") {
		t.Error("Ping script does not read the password from stdin")
	}
}

func TestActiveDirectoryPingRemoteError(t *testing.T) {
	impl := newADTestClient(t, ActiveDirectoryConfig{Server: "dc01.example.test"})
	defer stubADRun(func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
		if stdin != "" {
			t.Errorf("no-credential Ping sent stdin %q, want empty", stdin)
		}
		return adErrEnvelope(t, "server_unreachable", "The server is not operational"), "", nil
	})()

	_, err := impl.Ping(t.Context())
	if err == nil {
		t.Fatal("Ping succeeded, want server_unreachable error")
	}
	if !errors.Is(err, ErrActiveDirectoryServerUnreachable) {
		t.Errorf("errors.Is(err, ErrActiveDirectoryServerUnreachable) = false for %v", err)
	}
	var rerr *ResourceError
	if !errors.As(err, &rerr) || rerr.Resource != activeDirectoryResource {
		t.Errorf("typed resource = %+v, want resource %q", rerr, activeDirectoryResource)
	}
	if rerr != nil && rerr.Context["ad_server"] != "dc01.example.test" {
		t.Errorf("error context ad_server = %q", rerr.Context["ad_server"])
	}
}

func TestActiveDirectoryPingTransportError(t *testing.T) {
	impl := newADTestClient(t, ActiveDirectoryConfig{})
	defer stubADRun(func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
		return "", "", errors.New("dial boom")
	})()

	_, err := impl.Ping(t.Context())
	if !errors.Is(err, ErrActiveDirectoryUnknown) {
		t.Errorf("transport error mapped to %v, want unknown kind", err)
	}
}
