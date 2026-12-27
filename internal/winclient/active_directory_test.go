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
func TestActiveDirectoryClassify_AcceptableRangeIsInvalidInput(t *testing.T) {
	type adClassifyRow struct {
		pattern string
		kind    string
		re      *regexp.Regexp
	}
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
	// The invalid_input row must be last: that ordering is what keeps
	// the generic "acceptable range" motif from shadowing specific kinds.
	last := rows[len(rows)-1]
	if last.kind != "invalid_input" {
		t.Fatalf("last classifier row kind = %q, want invalid_input (rows: %+v)", last.kind, rows)
	}
	if !strings.Contains(last.pattern, "acceptable range") {
		t.Fatalf("invalid_input pattern %q must carry the F10 'acceptable range' motif", last.pattern)
	}

	classify := func(msg string) string {
		for _, r := range rows {
			if r.re.MatchString(msg) {
				return r.kind
			}
		}
		return "unknown"
	}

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
