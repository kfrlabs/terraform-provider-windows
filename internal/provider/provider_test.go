// Package provider — unit tests for the provider entrypoint (provider.go).
//
// These tests exercise Metadata, Schema, Resources, DataSources, pathAttr and
// the Configure handler. Configure is driven with a tfsdk.Config built from a
// tftypes.Value to cover both error paths (missing credentials, invalid
// timeout) and the happy path (a fully populated config that constructs a
// *winclient.Client).
package provider

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"golang.org/x/crypto/ssh"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func TestProvider_New(t *testing.T) {
	ctor := New("test-version")
	if ctor == nil {
		t.Fatal("New returned nil constructor")
	}
	p := ctor()
	if p == nil {
		t.Fatal("constructor returned nil provider")
	}
}

func TestProvider_Metadata(t *testing.T) {
	p := &windowsProvider{version: "v0"}
	resp := &provider.MetadataResponse{}
	p.Metadata(context.Background(), provider.MetadataRequest{}, resp)
	if resp.TypeName != "windows" {
		t.Errorf("TypeName = %q", resp.TypeName)
	}
	if resp.Version != "v0" {
		t.Errorf("Version = %q", resp.Version)
	}
}

func TestProvider_Schema(t *testing.T) {
	p := &windowsProvider{}
	resp := &provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, resp)
	for _, k := range []string{"host", "port", "username", "password", "timeout"} {
		if _, ok := resp.Schema.Attributes[k]; !ok {
			t.Errorf("provider schema missing %q", k)
		}
	}
}

func TestProvider_ResourcesAndDataSources(t *testing.T) {
	p := &windowsProvider{}
	if got := len(p.Resources(context.Background())); got != 45 {
		t.Errorf("Resources len = %d, want 45 (certificate + directory + disk + dns_client + domain_membership + dsc_resource + service + smb_share + feature + firewall_profile + hostname + iis_app_pool + iis_binding + iis_site + language_pack + local_group + local_group_member + local_user + ntp + pagefile + registry_value + registry_key + environment_variable + eventlog + scheduled_task + firewall_rule + winget_package + legacy_package + file + file_acl + net_ip_address + net_route + partition + power_plan + timezone + volume + ssh_server + capability + update_settings + powershell_module + powershell_profile + ad_group + ad_group_membership + ad_organizational_unit + ad_user)", got)
	}
	if got := len(p.DataSources(context.Background())); got != 50 {
		t.Errorf("DataSources len = %d, want 50 (certificate + directory + disk + dns_client + domain_membership + dsc_resource + feature + file + file_acl + firewall_profile + hostname + iis_app_pool + iis_binding + iis_site + installed_software + language_pack + legacy_package + local_group + local_group_member + local_groups + local_user + local_users + ntp + pagefile + registry_value + registry_key + service + smb_share + ssh_server + environment_variable + eventlog + scheduled_task + firewall_rule + winget_package + net_ip_address + net_route + network_adapters + os_info + partition + power_plan + timezone + volume + capability + update_settings + powershell_module + powershell_profile + ad_group + ad_group_membership + ad_organizational_unit + ad_user)", got)
	}
}

func TestPathAttr(t *testing.T) {
	if p := pathAttr("host"); p.String() == "" {
		t.Error("pathAttr should produce a non-empty Path")
	}
}

// providerConfigObjectType matches the provider schema.
func providerConfigObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"host":                     tftypes.String,
		"port":                     tftypes.Number,
		"username":                 tftypes.String,
		"password":                 tftypes.String,
		"timeout":                  tftypes.String,
		"private_key":              tftypes.String,
		"private_key_path":         tftypes.String,
		"private_key_passphrase":   tftypes.String,
		"use_agent":                tftypes.Bool,
		"known_hosts_path":         tftypes.String,
		"host_key":                 tftypes.String,
		"insecure_ignore_host_key": tftypes.Bool,
		"max_sessions":             tftypes.Number,
		"active_directory":         providerActiveDirectoryObjectType(),
	}}
}

// providerActiveDirectoryObjectType matches the active_directory
// nested block type in the provider schema.
func providerActiveDirectoryObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"server":   tftypes.String,
		"username": tftypes.String,
		"password": tftypes.String,
	}}
}

// activeDirectoryCfgOptions mirrors the active_directory block
// attributes a test wants to set; a nil field is a null attribute.
type activeDirectoryCfgOptions struct {
	server   *string
	username *string
	password *string
}

// providerCfgOptions mirrors the provider attributes a test wants to set; a
// nil field is a null attribute.
type providerCfgOptions struct {
	host                  *string
	port                  *int64
	username              *string
	password              *string
	timeout               *string
	privateKey            *string
	privateKeyPath        *string
	privateKeyPassphrase  *string
	useAgent              *bool
	knownHostsPath        *string
	hostKey               *string
	insecureIgnoreHostKey *bool
	maxSessions           *int64
	activeDirectory       *activeDirectoryCfgOptions
}

func providerCfgValue(o providerCfgOptions) tftypes.Value {
	s := func(p *string) tftypes.Value {
		if p == nil {
			return tftypes.NewValue(tftypes.String, nil)
		}
		return tftypes.NewValue(tftypes.String, *p)
	}
	b := func(p *bool) tftypes.Value {
		if p == nil {
			return tftypes.NewValue(tftypes.Bool, nil)
		}
		return tftypes.NewValue(tftypes.Bool, *p)
	}
	n := func(p *int64) tftypes.Value {
		if p == nil {
			return tftypes.NewValue(tftypes.Number, nil)
		}
		return tftypes.NewValue(tftypes.Number, *p)
	}
	ad := tftypes.NewValue(providerActiveDirectoryObjectType(), nil)
	if o.activeDirectory != nil {
		ad = tftypes.NewValue(providerActiveDirectoryObjectType(), map[string]tftypes.Value{
			"server":   s(o.activeDirectory.server),
			"username": s(o.activeDirectory.username),
			"password": s(o.activeDirectory.password),
		})
	}
	return tftypes.NewValue(providerConfigObjectType(), map[string]tftypes.Value{
		"host":                     s(o.host),
		"port":                     n(o.port),
		"username":                 s(o.username),
		"password":                 s(o.password),
		"timeout":                  s(o.timeout),
		"private_key":              s(o.privateKey),
		"private_key_path":         s(o.privateKeyPath),
		"private_key_passphrase":   s(o.privateKeyPassphrase),
		"use_agent":                b(o.useAgent),
		"known_hosts_path":         s(o.knownHostsPath),
		"host_key":                 s(o.hostKey),
		"insecure_ignore_host_key": b(o.insecureIgnoreHostKey),
		"max_sessions":             n(o.maxSessions),
		"active_directory":         ad,
	})
}

// clearProviderEnv keeps the ambient environment from leaking into a test:
// every provider attribute has an env fallback, including the host-key ones.
// Each variable is set to "" which ResolveFromEnv treats as unset.
func clearProviderEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		winclient.EnvHost, winclient.EnvPort, winclient.EnvUsername, winclient.EnvPassword,
		winclient.EnvPrivateKey, winclient.EnvPrivateKeyPath, winclient.EnvPrivateKeyPassphrase,
		winclient.EnvUseAgent, winclient.EnvKnownHosts, winclient.EnvHostKey,
		winclient.EnvInsecureIgnoreHostKey, winclient.EnvTimeout,
		winclient.EnvMaxSessions,
		winclient.EnvActiveDirectoryServer, winclient.EnvActiveDirectoryUsername,
		winclient.EnvActiveDirectoryPassword,
	} {
		t.Setenv(k, "")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
}

// testHostKey returns an ed25519 public key in authorized_keys form, suitable
// for the host_key attribute.
func testHostKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("wrap key: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func configureProvider(t *testing.T, o providerCfgOptions) *provider.ConfigureResponse {
	t.Helper()
	p := &windowsProvider{}
	schemaResp := &provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, schemaResp)

	cfg := tfsdk.Config{Schema: schemaResp.Schema, Raw: providerCfgValue(o)}
	resp := &provider.ConfigureResponse{}
	p.Configure(context.Background(), provider.ConfigureRequest{Config: cfg}, resp)
	return resp
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func int64Ptr(v int64) *int64 { return &v }

// TestProvider_Configure_HappyPath covers the full success path: credentials
// plus a pinned host key; the response gets a non-nil ResourceData (our
// *winclient.Client).
func TestProvider_Configure_HappyPath(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		timeout:  strPtr("15s"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if resp.ResourceData == nil || resp.DataSourceData == nil {
		t.Error("Configure should populate ResourceData and DataSourceData")
	}
}

// Key-based auth with no password at all must configure cleanly: the password
// is no longer a required attribute.
func TestProvider_Configure_KeyOnly(t *testing.T) {
	clearProviderEnv(t)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(&priv, "")
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	resp := configureProvider(t, providerCfgOptions{
		host:       strPtr("10.0.0.1"),
		username:   strPtr("admin"),
		privateKey: strPtr(string(pem.EncodeToMemory(block))),
		hostKey:    strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if resp.ResourceData == nil {
		t.Error("Configure should populate ResourceData")
	}
}

func TestProvider_Configure_MissingCredentials(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diags for missing host/user/credentials")
	}
}

// Credentials present but no way to establish who the server is: the provider
// must refuse rather than connect blindly.
func TestProvider_Configure_FailsClosedWithoutHostVerification(t *testing.T) {
	clearProviderEnv(t)
	// os.UserHomeDir honours HOME on Unix but %USERPROFILE% on Windows, so
	// both must point at an empty dir or the test reads the real profile's
	// known_hosts on Windows and wrongly passes.
	emptyHome := t.TempDir()
	t.Setenv("HOME", emptyHome)
	t.Setenv("USERPROFILE", emptyHome)

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error when the host key cannot be verified")
	}
}

// The opt-out must work, and must be impossible to take silently.
func TestProvider_Configure_InsecureOptOutWarns(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:                  strPtr("10.0.0.1"),
		username:              strPtr("admin"),
		password:              strPtr("secret"),
		insecureIgnoreHostKey: boolPtr(true),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Fatal("disabling host key verification must emit a warning")
	}
	if resp.ResourceData == nil {
		t.Error("Configure should still populate ResourceData")
	}
}

// Ambiguous host-key configuration is rejected rather than resolved by
// silent precedence.
func TestProvider_Configure_RejectsConflictingHostKeyOptions(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:           strPtr("10.0.0.1"),
		username:       strPtr("admin"),
		password:       strPtr("secret"),
		hostKey:        strPtr(testHostKey(t)),
		knownHostsPath: strPtr("/etc/ssh/known_hosts"),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("host_key combined with known_hosts_path should be rejected")
	}
}

// Env fallbacks must cover the new attributes, since acceptance tests and CI
// configure the provider entirely through the environment.
func TestProvider_Configure_HostKeyFromEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(winclient.EnvHostKey, testHostKey(t))

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("WINDOWS_HOST_KEY should satisfy host verification, got: %v", resp.Diagnostics)
	}
}

// Issue #552: an aliased provider that explicitly sets password = "" and
// host_key = "" must not inherit WINDOWS_PASSWORD / WINDOWS_HOST_KEY from
// the environment — that credential must never be offered to this host, and
// a refilled host_key would also collide with the explicit known_hosts_path.
// Key-based auth is configured so Configure succeeds with no password at
// all, which isolates the env-refill behaviour from missing-credential
// errors.
func TestProvider_Configure_ExplicitEmptyDoesNotFallBackToEnv(t *testing.T) {
	clearProviderEnv(t)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(&priv, "")
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	knownHostsPath := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHostsPath, []byte{}, 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	t.Setenv(winclient.EnvPassword, "env-password")
	t.Setenv(winclient.EnvHostKey, testHostKey(t))

	resp := configureProvider(t, providerCfgOptions{
		host:           strPtr("10.0.0.1"),
		username:       strPtr("admin"),
		password:       strPtr(""),
		privateKey:     strPtr(string(pem.EncodeToMemory(block))),
		knownHostsPath: strPtr(knownHostsPath),
		hostKey:        strPtr(""),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("explicit empty password/host_key must not fall back to env, got: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().Password; got != "" {
		t.Errorf("Password = %q, want explicit empty (no WINDOWS_PASSWORD refill)", got)
	}
	if got := c.Config().HostKey; got != "" {
		t.Errorf("HostKey = %q, want explicit empty (no WINDOWS_HOST_KEY refill)", got)
	}
	if got := c.Config().KnownHostsPath; got != knownHostsPath {
		t.Errorf("KnownHostsPath = %q, want %q", got, knownHostsPath)
	}
}

// The unset (null) counterpart of the #552 case: an attribute left unset
// still falls back to the environment exactly as before.
func TestProvider_Configure_UnsetPasswordFallsBackToEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvPassword, "env-password")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unset password should fall back to WINDOWS_PASSWORD, got: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().Password; got != "env-password" {
		t.Errorf("Password = %q, want env-password from WINDOWS_PASSWORD", got)
	}
}

// Issue #552 downstream behaviour: username = "" is honoured as set, so the
// WINDOWS_USERNAME fallback is blocked and Configure fails loudly on the
// username attribute instead of silently using the environment username
// against this host.
func TestProvider_Configure_ExplicitEmptyUsernameBlocksEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvUsername, "env-user")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr(""),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for explicit empty username with WINDOWS_USERNAME set")
	}
	if !configureHasAttributeError(resp, "username") {
		t.Errorf("explicit empty username should error on the username attribute, got: %v", resp.Diagnostics)
	}
}

func TestProvider_Configure_InvalidTimeout(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("x"),
		username: strPtr("u"),
		password: strPtr("p"),
		timeout:  strPtr("not-a-duration"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for invalid timeout")
	}
}

// WINDOWS_TIMEOUT must bound the dial when the timeout attribute is unset,
// since env-only configuration is the norm on CI / Terraform Cloud.
func TestProvider_Configure_TimeoutFromEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvTimeout, "45s")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().Timeout; got != 45*time.Second {
		t.Errorf("dial timeout = %v, want 45s from WINDOWS_TIMEOUT", got)
	}
}

// An explicit timeout attribute wins over WINDOWS_TIMEOUT.
func TestProvider_Configure_TimeoutAttributeWinsOverEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvTimeout, "45s")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		timeout:  strPtr("15s"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().Timeout; got != 15*time.Second {
		t.Errorf("dial timeout = %v, want explicit 15s", got)
	}
}

// A set-but-malformed WINDOWS_TIMEOUT is an error on the timeout attribute
// rather than a silent fallback to the 30s default (issue #397).
func TestProvider_Configure_MalformedTimeoutEnvIsError(t *testing.T) {
	for _, bad := range []string{"soon", "0", "0s", "-5s"} {
		t.Run(bad, func(t *testing.T) {
			clearProviderEnv(t)
			t.Setenv(winclient.EnvTimeout, bad)

			resp := configureProvider(t, providerCfgOptions{
				host:     strPtr("10.0.0.1"),
				username: strPtr("admin"),
				password: strPtr("secret"),
				hostKey:  strPtr(testHostKey(t)),
			})
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diag for WINDOWS_TIMEOUT=%q", bad)
			}
			if !configureHasAttributeError(resp, "timeout") {
				t.Errorf("WINDOWS_TIMEOUT=%q should error on the timeout attribute, got: %v", bad, resp.Diagnostics)
			}
		})
	}
}

// Without max_sessions or WINDOWS_MAX_SESSIONS the pool defaults to 4
// (issue #180).
func TestProvider_Configure_MaxSessionsDefaultsToFour(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().MaxSessions; got != winclient.DefaultMaxSessions {
		t.Errorf("MaxSessions = %d, want default %d", got, winclient.DefaultMaxSessions)
	}
}

// WINDOWS_MAX_SESSIONS must bound the pool when the attribute is unset.
func TestProvider_Configure_MaxSessionsFromEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvMaxSessions, "2")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().MaxSessions; got != 2 {
		t.Errorf("MaxSessions = %d, want 2 from WINDOWS_MAX_SESSIONS", got)
	}
}

// An explicit max_sessions attribute wins over WINDOWS_MAX_SESSIONS.
func TestProvider_Configure_MaxSessionsAttributeWinsOverEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvMaxSessions, "2")

	resp := configureProvider(t, providerCfgOptions{
		host:        strPtr("10.0.0.1"),
		username:    strPtr("admin"),
		password:    strPtr("secret"),
		hostKey:     strPtr(testHostKey(t)),
		maxSessions: int64Ptr(6),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().MaxSessions; got != 6 {
		t.Errorf("MaxSessions = %d, want explicit 6", got)
	}
}

// WINDOWS_MAX_SESSIONS values are validated like the attribute: an
// out-of-range, malformed or non-positive value fails on max_sessions
// (issue #397).
func TestProvider_Configure_MaxSessionsEnvValues(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		wantErr bool
	}{
		{"above MaxMaxSessions fails", fmt.Sprintf("%d", winclient.MaxMaxSessions+1), true},
		{"malformed fails", "soon", true},
		{"zero fails", "0", true},
		{"negative fails", "-3", true},
		{"float fails", "4.5", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearProviderEnv(t)
			t.Setenv(winclient.EnvMaxSessions, tc.value)

			resp := configureProvider(t, providerCfgOptions{
				host:     strPtr("10.0.0.1"),
				username: strPtr("admin"),
				password: strPtr("secret"),
				hostKey:  strPtr(testHostKey(t)),
			})
			if tc.wantErr {
				if !resp.Diagnostics.HasError() {
					t.Fatalf("expected error diag for WINDOWS_MAX_SESSIONS=%q", tc.value)
				}
				if !configureHasAttributeError(resp, "max_sessions") {
					t.Errorf("WINDOWS_MAX_SESSIONS=%q should error on the max_sessions attribute, got: %v", tc.value, resp.Diagnostics)
				}
				return
			}
			if resp.Diagnostics.HasError() {
				t.Fatalf("WINDOWS_MAX_SESSIONS=%q should fall back to default, got: %v", tc.value, resp.Diagnostics)
			}
			c, ok := resp.ResourceData.(*winclient.Client)
			if !ok {
				t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
			}
			if got := c.Config().MaxSessions; got != winclient.DefaultMaxSessions {
				t.Errorf("MaxSessions = %d, want default %d for WINDOWS_MAX_SESSIONS=%q", got, winclient.DefaultMaxSessions, tc.value)
			}
		})
	}
}

// An out-of-range max_sessions must fail Configure rather than build a
// pool sshd cannot serve.
func TestProvider_Configure_InvalidMaxSessions(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:        strPtr("10.0.0.1"),
		username:    strPtr("admin"),
		password:    strPtr("secret"),
		hostKey:     strPtr(testHostKey(t)),
		maxSessions: int64Ptr(-1),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for negative max_sessions")
	}
}

// ---------------------------------------------------------------------------
// Schema validators (issue #328 datasource hygiene): fail fast at plan time.
// ---------------------------------------------------------------------------

// The port range validator must reject values that could never dial while
// letting null (unset, WINDOWS_PORT fallback) through untouched.
func TestProvider_Schema_PortRangeValidator(t *testing.T) {
	p := &windowsProvider{}
	schemaResp := &provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, schemaResp)

	attr, ok := schemaResp.Schema.Attributes["port"]
	if !ok {
		t.Fatal("provider schema missing port attribute")
	}
	portAttr, ok := attr.(schema.Int64Attribute)
	if !ok {
		t.Fatalf("port attribute is %T, want schema.Int64Attribute", attr)
	}
	if len(portAttr.Validators) == 0 {
		t.Fatal("port must carry a range validator (int64validator.Between 1..65535)")
	}

	for _, tc := range []struct {
		name    string
		value   types.Int64
		wantErr bool
	}{
		{"null skips validation (env fallback)", types.Int64Null(), false},
		{"zero is not a dialable port", types.Int64Value(0), true},
		{"negative is not a dialable port", types.Int64Value(-1), true},
		{"above 65535 is not a dialable port", types.Int64Value(70000), true},
		{"ssh default", types.Int64Value(22), false},
		{"upper bound", types.Int64Value(65535), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diagsResp validator.Int64Response
			for _, v := range portAttr.Validators {
				v.ValidateInt64(context.Background(), validator.Int64Request{
					Path:        path.Root("port"),
					ConfigValue: tc.value,
				}, &diagsResp)
			}
			if got := diagsResp.Diagnostics.HasError(); got != tc.wantErr {
				t.Errorf("port %v: HasError = %v, want %v (%v)", tc.value, got, tc.wantErr, diagsResp.Diagnostics)
			}
		})
	}
}

// The host validator must reject an explicitly configured empty string while
// letting null (unset, WINDOWS_HOST fallback) through untouched. Timeout
// duration parsing is already covered by TestProvider_Configure_InvalidTimeout.
func TestProvider_Schema_HostValidator(t *testing.T) {
	p := &windowsProvider{}
	schemaResp := &provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, schemaResp)

	attr, ok := schemaResp.Schema.Attributes["host"]
	if !ok {
		t.Fatal("provider schema missing host attribute")
	}
	hostAttr, ok := attr.(schema.StringAttribute)
	if !ok {
		t.Fatalf("host attribute is %T, want schema.StringAttribute", attr)
	}
	if len(hostAttr.Validators) == 0 {
		t.Fatal("host must carry a validator rejecting empty strings")
	}

	for _, tc := range []struct {
		name    string
		value   types.String
		wantErr bool
	}{
		{"null skips validation (env fallback)", types.StringNull(), false},
		{"empty string fails fast", types.StringValue(""), true},
		{"hostname", types.StringValue("winhost01"), false},
		{"ipv4", types.StringValue("10.0.0.1"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diagsResp validator.StringResponse
			for _, v := range hostAttr.Validators {
				v.ValidateString(context.Background(), validator.StringRequest{
					Path:        path.Root("host"),
					ConfigValue: tc.value,
				}, &diagsResp)
			}
			if got := diagsResp.Diagnostics.HasError(); got != tc.wantErr {
				t.Errorf("host %v: HasError = %v, want %v (%v)", tc.value, got, tc.wantErr, diagsResp.Diagnostics)
			}
		})
	}
}

// The max_sessions range validator must reject values the pool could never
// serve while letting null (unset, WINDOWS_MAX_SESSIONS fallback) through
// untouched.
func TestProvider_Schema_MaxSessionsValidator(t *testing.T) {
	p := &windowsProvider{}
	schemaResp := &provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, schemaResp)

	attr, ok := schemaResp.Schema.Attributes["max_sessions"]
	if !ok {
		t.Fatal("provider schema missing max_sessions attribute")
	}
	maxAttr, ok := attr.(schema.Int64Attribute)
	if !ok {
		t.Fatalf("max_sessions attribute is %T, want schema.Int64Attribute", attr)
	}
	if len(maxAttr.Validators) == 0 {
		t.Fatal("max_sessions must carry a range validator (int64validator.Between 1..MaxMaxSessions)")
	}

	for _, tc := range []struct {
		name    string
		value   types.Int64
		wantErr bool
	}{
		{"null skips validation (env fallback)", types.Int64Null(), false},
		{"zero is not a usable pool size", types.Int64Value(0), true},
		{"negative is not a usable pool size", types.Int64Value(-1), true},
		{"above MaxMaxSessions cannot be served", types.Int64Value(winclient.MaxMaxSessions + 1), true},
		{"lower bound", types.Int64Value(1), false},
		{"default", types.Int64Value(winclient.DefaultMaxSessions), false},
		{"upper bound", types.Int64Value(winclient.MaxMaxSessions), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diagsResp validator.Int64Response
			for _, v := range maxAttr.Validators {
				v.ValidateInt64(context.Background(), validator.Int64Request{
					Path:        path.Root("max_sessions"),
					ConfigValue: tc.value,
				}, &diagsResp)
			}
			if got := diagsResp.Diagnostics.HasError(); got != tc.wantErr {
				t.Errorf("max_sessions %v: HasError = %v, want %v (%v)", tc.value, got, tc.wantErr, diagsResp.Diagnostics)
			}
		})
	}
}

// The timeout validator must reject values that are not positive Go
// durations while letting null and unknown (unset, WINDOWS_TIMEOUT fallback)
// through untouched.
func TestProvider_Schema_TimeoutValidator(t *testing.T) {
	p := &windowsProvider{}
	schemaResp := &provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, schemaResp)

	attr, ok := schemaResp.Schema.Attributes["timeout"]
	if !ok {
		t.Fatal("provider schema missing timeout attribute")
	}
	timeoutAttr, ok := attr.(schema.StringAttribute)
	if !ok {
		t.Fatalf("timeout attribute is %T, want schema.StringAttribute", attr)
	}
	if len(timeoutAttr.Validators) == 0 {
		t.Fatal("timeout must carry a validator rejecting non-positive durations")
	}

	for _, tc := range []struct {
		name    string
		value   types.String
		wantErr bool
	}{
		{"null skips validation (env fallback)", types.StringNull(), false},
		{"unknown skips validation", types.StringUnknown(), false},
		{"seconds", types.StringValue("30s"), false},
		{"minutes", types.StringValue("2m"), false},
		{"unparsable fails fast", types.StringValue("not-a-duration"), true},
		{"negative fails fast", types.StringValue("-5s"), true},
		{"zero fails fast", types.StringValue("0s"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diagsResp validator.StringResponse
			for _, v := range timeoutAttr.Validators {
				v.ValidateString(context.Background(), validator.StringRequest{
					Path:        path.Root("timeout"),
					ConfigValue: tc.value,
				}, &diagsResp)
			}
			if got := diagsResp.Diagnostics.HasError(); got != tc.wantErr {
				t.Errorf("timeout %v: HasError = %v, want %v (%v)", tc.value, got, tc.wantErr, diagsResp.Diagnostics)
			}
		})
	}
}

// configureHasAttributeError reports whether Configure failed with a
// diagnostic pointing at the given provider attribute.
func configureHasAttributeError(resp *provider.ConfigureResponse, name string) bool {
	for _, d := range resp.Diagnostics.Errors() {
		if dp, ok := d.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root(name)) {
			return true
		}
	}
	return false
}

// Non-positive or unparsable timeout attributes must fail Configure with a
// diagnostic on the timeout attribute (issue #350).
func TestProvider_Configure_InvalidTimeoutValues(t *testing.T) {
	for _, tc := range []string{"-5s", "0s", "not-a-duration"} {
		t.Run(tc, func(t *testing.T) {
			clearProviderEnv(t)

			resp := configureProvider(t, providerCfgOptions{
				host:     strPtr("10.0.0.1"),
				username: strPtr("admin"),
				password: strPtr("secret"),
				timeout:  strPtr(tc),
				hostKey:  strPtr(testHostKey(t)),
			})
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diag for timeout %q", tc)
			}
			if !configureHasAttributeError(resp, "timeout") {
				t.Errorf("timeout %q should error on the timeout attribute, got: %v", tc, resp.Diagnostics)
			}
		})
	}
}

// Out-of-range max_sessions attributes must fail Configure with a diagnostic
// on the max_sessions attribute (issue #350).
func TestProvider_Configure_InvalidMaxSessionsValues(t *testing.T) {
	for _, tc := range []int64{0, winclient.MaxMaxSessions + 1} {
		t.Run(fmt.Sprintf("max_sessions_%d", tc), func(t *testing.T) {
			clearProviderEnv(t)

			resp := configureProvider(t, providerCfgOptions{
				host:        strPtr("10.0.0.1"),
				username:    strPtr("admin"),
				password:    strPtr("secret"),
				hostKey:     strPtr(testHostKey(t)),
				maxSessions: int64Ptr(tc),
			})
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diag for max_sessions %d", tc)
			}
			if !configureHasAttributeError(resp, "max_sessions") {
				t.Errorf("max_sessions %d should error on the max_sessions attribute, got: %v", tc, resp.Diagnostics)
			}
		})
	}
}

// Boundary values that satisfy both validators must configure cleanly.
func TestProvider_Configure_ValidTimeoutAndMaxSessions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		timeout     string
		maxSessions int64
	}{
		{"lower bounds", "1s", 1},
		{"upper bounds", "2m", winclient.MaxMaxSessions},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearProviderEnv(t)

			resp := configureProvider(t, providerCfgOptions{
				host:        strPtr("10.0.0.1"),
				username:    strPtr("admin"),
				password:    strPtr("secret"),
				timeout:     strPtr(tc.timeout),
				hostKey:     strPtr(testHostKey(t)),
				maxSessions: int64Ptr(tc.maxSessions),
			})
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diags: %v", resp.Diagnostics)
			}
			if resp.ResourceData == nil {
				t.Error("Configure should populate ResourceData")
			}
		})
	}
}

// Set-but-malformed environment fallbacks are errors on their attribute path
// (issue #397): explicit HCL > set env > default, and a set env that cannot
// be parsed is never silently ignored.
func TestProvider_Configure_MalformedEnvIsError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T)
		attr  string
	}{
		{"port malformed", func(t *testing.T) { t.Setenv(winclient.EnvPort, "not-a-port") }, "port"},
		{"port zero", func(t *testing.T) { t.Setenv(winclient.EnvPort, "0") }, "port"},
		{"port out of range", func(t *testing.T) { t.Setenv(winclient.EnvPort, "65536") }, "port"},
		{"timeout malformed", func(t *testing.T) { t.Setenv(winclient.EnvTimeout, "soon") }, "timeout"},
		{"timeout zero", func(t *testing.T) { t.Setenv(winclient.EnvTimeout, "0s") }, "timeout"},
		{"max_sessions malformed", func(t *testing.T) { t.Setenv(winclient.EnvMaxSessions, "soon") }, "max_sessions"},
		{"max_sessions zero", func(t *testing.T) { t.Setenv(winclient.EnvMaxSessions, "0") }, "max_sessions"},
		{"use_agent malformed", func(t *testing.T) { t.Setenv(winclient.EnvUseAgent, "yes-please") }, "use_agent"},
		{"insecure malformed", func(t *testing.T) { t.Setenv(winclient.EnvInsecureIgnoreHostKey, "maybe") }, "insecure_ignore_host_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearProviderEnv(t)
			tc.setup(t)

			resp := configureProvider(t, providerCfgOptions{
				host:     strPtr("10.0.0.1"),
				username: strPtr("admin"),
				password: strPtr("secret"),
				hostKey:  strPtr(testHostKey(t)),
			})
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diag for %s", tc.name)
			}
			if !configureHasAttributeError(resp, tc.attr) {
				t.Errorf("%s should error on the %q attribute, got: %v", tc.name, tc.attr, resp.Diagnostics)
			}
		})
	}
}

// An out-of-range WINDOWS_PORT fails on the port attribute rather than
// silently defaulting to 22 (issue #397).
func TestProvider_Configure_PortEnvValues(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		wantErr bool
		attr    string
	}{
		{"valid port", "2222", false, ""},
		{"zero fails", "0", true, "port"},
		{"negative fails", "-1", true, "port"},
		{"above 65535 fails", "65536", true, "port"},
		{"malformed fails", "twenty-two", true, "port"},
		{"trailing space fails", "22 ", true, "port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearProviderEnv(t)
			t.Setenv(winclient.EnvPort, tc.value)

			resp := configureProvider(t, providerCfgOptions{
				host:     strPtr("10.0.0.1"),
				username: strPtr("admin"),
				password: strPtr("secret"),
				hostKey:  strPtr(testHostKey(t)),
			})
			if tc.wantErr {
				if !resp.Diagnostics.HasError() {
					t.Fatalf("expected error diag for WINDOWS_PORT=%q", tc.value)
				}
				if !configureHasAttributeError(resp, tc.attr) {
					t.Errorf("WINDOWS_PORT=%q should error on the %q attribute, got: %v", tc.value, tc.attr, resp.Diagnostics)
				}
				return
			}
			if resp.Diagnostics.HasError() {
				t.Fatalf("WINDOWS_PORT=%q should configure cleanly, got: %v", tc.value, resp.Diagnostics)
			}
			c, ok := resp.ResourceData.(*winclient.Client)
			if !ok {
				t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
			}
			if got := c.Config().Port; got != 2222 {
				t.Errorf("Port = %d, want 2222 from WINDOWS_PORT", got)
			}
		})
	}
}

// An explicit port attribute wins over WINDOWS_PORT, even a malformed one.
func TestProvider_Configure_PortAttributeWinsOverEnv(t *testing.T) {
	for _, env := range []string{"2222", "not-a-port"} {
		t.Run("env_"+env, func(t *testing.T) {
			clearProviderEnv(t)
			t.Setenv(winclient.EnvPort, env)

			resp := configureProvider(t, providerCfgOptions{
				host:     strPtr("10.0.0.1"),
				port:     int64Ptr(2200),
				username: strPtr("admin"),
				password: strPtr("secret"),
				hostKey:  strPtr(testHostKey(t)),
			})
			if resp.Diagnostics.HasError() {
				t.Fatalf("explicit port should win over WINDOWS_PORT=%q, got: %v", env, resp.Diagnostics)
			}
			c, ok := resp.ResourceData.(*winclient.Client)
			if !ok {
				t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
			}
			if got := c.Config().Port; got != 2200 {
				t.Errorf("Port = %d, want explicit 2200 over WINDOWS_PORT=%q", got, env)
			}
		})
	}
}

// An explicit insecure_ignore_host_key=false wins over
// WINDOWS_INSECURE_IGNORE_HOST_KEY=true (issue #397): verification stays on
// and no opt-out warning is emitted.
func TestProvider_Configure_InsecureExplicitFalseWinsOverEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvInsecureIgnoreHostKey, "true")

	resp := configureProvider(t, providerCfgOptions{
		host:                  strPtr("10.0.0.1"),
		username:              strPtr("admin"),
		password:              strPtr("secret"),
		hostKey:               strPtr(testHostKey(t)),
		insecureIgnoreHostKey: boolPtr(false),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("explicit false should win over env true, got: %v", resp.Diagnostics)
	}
	if resp.Diagnostics.WarningsCount() != 0 {
		t.Errorf("explicit false over env true must not warn, got: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if v := c.Config().InsecureIgnoreHostKey; v == nil || *v {
		t.Error("effective InsecureIgnoreHostKey should be false when HCL false wins over env true")
	}
}

// An explicit insecure_ignore_host_key=true still opts out with a warning,
// and the environment can opt out when HCL is unset.
func TestProvider_Configure_InsecureEnvTrueOptsOut(t *testing.T) {
	t.Run("explicit true warns", func(t *testing.T) {
		clearProviderEnv(t)

		resp := configureProvider(t, providerCfgOptions{
			host:                  strPtr("10.0.0.1"),
			username:              strPtr("admin"),
			password:              strPtr("secret"),
			insecureIgnoreHostKey: boolPtr(true),
		})
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diags: %v", resp.Diagnostics)
		}
		if resp.Diagnostics.WarningsCount() == 0 {
			t.Error("explicit insecure true must warn")
		}
	})

	t.Run("env true warns when HCL unset", func(t *testing.T) {
		clearProviderEnv(t)
		t.Setenv(winclient.EnvInsecureIgnoreHostKey, "true")

		resp := configureProvider(t, providerCfgOptions{
			host:     strPtr("10.0.0.1"),
			username: strPtr("admin"),
			password: strPtr("secret"),
		})
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diags: %v", resp.Diagnostics)
		}
		if resp.Diagnostics.WarningsCount() == 0 {
			t.Error("WINDOWS_INSECURE_IGNORE_HOST_KEY=true should warn when HCL is unset")
		}
		c, ok := resp.ResourceData.(*winclient.Client)
		if !ok {
			t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
		}
		if v := c.Config().InsecureIgnoreHostKey; v == nil || !*v {
			t.Error("effective InsecureIgnoreHostKey should be true from the environment")
		}
	})

	t.Run("env true with HCL host_key errors", func(t *testing.T) {
		clearProviderEnv(t)
		t.Setenv(winclient.EnvInsecureIgnoreHostKey, "true")

		resp := configureProvider(t, providerCfgOptions{
			host:     strPtr("10.0.0.1"),
			username: strPtr("admin"),
			password: strPtr("secret"),
			hostKey:  strPtr(testHostKey(t)),
		})
		if !resp.Diagnostics.HasError() {
			t.Fatal("env insecure true combined with HCL host_key should be rejected")
		}
	})
}

// An explicit use_agent wins over the environment, even a malformed value.
func TestProvider_Configure_UseAgentAttributeWinsOverMalformedEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvUseAgent, "yes-please")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		useAgent: boolPtr(false),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("explicit use_agent should win over malformed env, got: %v", resp.Diagnostics)
	}
}

// An explicit timeout wins over the environment, even a malformed value
// (issue #397): cfg.Timeout is seeded from HCL before ResolveFromEnv so the
// malformed WINDOWS_TIMEOUT is never validated.
func TestProvider_Configure_TimeoutAttributeWinsOverMalformedEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvTimeout, "soon")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		timeout:  strPtr("15s"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("explicit timeout should win over malformed env, got: %v", resp.Diagnostics)
	}
	c, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData = %T, want *winclient.Client", resp.ResourceData)
	}
	if got := c.Config().Timeout; got != 15*time.Second {
		t.Errorf("dial timeout = %v, want explicit 15s over malformed WINDOWS_TIMEOUT", got)
	}
}

// An explicit port=0 is not a dialable port and must fail on the port
// attribute rather than silently defaulting to 22: cfg.Port 0 is
// indistinguishable from unset, so Configure checks the HCL attribute
// directly.
func TestProvider_Configure_ExplicitPortZeroIsError(t *testing.T) {
	for _, tc := range []int64{0, -1, 70000} {
		t.Run(fmt.Sprintf("port_%d", tc), func(t *testing.T) {
			clearProviderEnv(t)

			resp := configureProvider(t, providerCfgOptions{
				host:     strPtr("10.0.0.1"),
				port:     int64Ptr(tc),
				username: strPtr("admin"),
				password: strPtr("secret"),
				hostKey:  strPtr(testHostKey(t)),
			})
			if !resp.Diagnostics.HasError() {
				t.Fatalf("expected error diag for explicit port %d", tc)
			}
			if !configureHasAttributeError(resp, "port") {
				t.Errorf("explicit port %d should error on the port attribute, got: %v", tc, resp.Diagnostics)
			}
		})
	}
}

// --- active_directory block (issue #531) -----------------------------------

func adConfigureOptions(ad *activeDirectoryCfgOptions) providerCfgOptions {
	return providerCfgOptions{
		host:            strPtr("10.0.0.1"),
		username:        strPtr("admin"),
		password:        strPtr("secret"),
		activeDirectory: ad,
	}
}

func configuredAD(t *testing.T, resp *provider.ConfigureResponse) winclient.ActiveDirectoryConfig {
	t.Helper()
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure failed: %v", resp.Diagnostics)
	}
	client, ok := resp.ResourceData.(*winclient.Client)
	if !ok {
		t.Fatalf("ResourceData is %T, want *winclient.Client", resp.ResourceData)
	}
	return client.Config().ActiveDirectory
}

func TestProvider_Configure_ActiveDirectoryBlock(t *testing.T) {
	clearProviderEnv(t)
	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
		activeDirectory: &activeDirectoryCfgOptions{
			server:   strPtr("dc01.example.test"),
			username: strPtr("EXAMPLE\\svc-terraform"),
			password: strPtr("ad-secret"),
		},
	})
	ad := configuredAD(t, resp)
	want := winclient.ActiveDirectoryConfig{
		Server: "dc01.example.test", Username: "EXAMPLE\\svc-terraform", Password: "ad-secret",
	}
	if ad != want {
		t.Errorf("ActiveDirectory = %+v, want %+v", ad, want)
	}
}

func TestProvider_Configure_ActiveDirectoryServerOnlyBlock(t *testing.T) {
	clearProviderEnv(t)
	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
		activeDirectory: &activeDirectoryCfgOptions{
			server: strPtr("dc01.example.test"),
		},
	})
	ad := configuredAD(t, resp)
	if ad.Server != "dc01.example.test" || ad.Username != "" || ad.Password != "" {
		t.Errorf("ActiveDirectory = %+v, want server only", ad)
	}
}

func TestProvider_Configure_ActiveDirectoryUsernameWithoutPassword(t *testing.T) {
	clearProviderEnv(t)
	resp := configureProvider(t, adConfigureOptions(&activeDirectoryCfgOptions{
		username: strPtr("EXAMPLE\\svc-terraform"),
	}))
	// hostKey is absent from adConfigureOptions, so Configure may also
	// fail closed on host verification; the AD diagnostic is the one
	// under test and must be present regardless.
	if !configureHasAttributeError(resp, "active_directory") {
		t.Errorf("expected error on active_directory attribute, got: %v", resp.Diagnostics)
	}
}

func TestProvider_Configure_ActiveDirectoryFromEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvActiveDirectoryServer, "dc-env.example.test")
	t.Setenv(winclient.EnvActiveDirectoryUsername, "EXAMPLE\\svc-env")
	t.Setenv(winclient.EnvActiveDirectoryPassword, "env-secret")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
	})
	ad := configuredAD(t, resp)
	want := winclient.ActiveDirectoryConfig{
		Server: "dc-env.example.test", Username: "EXAMPLE\\svc-env", Password: "env-secret",
	}
	if ad != want {
		t.Errorf("ActiveDirectory = %+v, want %+v", ad, want)
	}
}

// TestProvider_Configure_ActiveDirectoryEnvNewlinePassword_Issue627: a
// WINDOWS_AD_PASSWORD carrying a line break (e.g. an untrimmed secret
// file) must be rejected at Configure time, before any dial, and the
// diagnostic must not echo the secret.
func TestProvider_Configure_ActiveDirectoryEnvNewlinePassword_Issue627(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvActiveDirectoryUsername, "EXAMPLE\\svc-env")
	t.Setenv(winclient.EnvActiveDirectoryPassword, "a\nb")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if !configureHasAttributeError(resp, "active_directory") {
		t.Fatalf("expected active_directory error for newline AD password, got: %v", resp.Diagnostics)
	}
	for _, d := range resp.Diagnostics.Errors() {
		if strings.Contains(d.Summary()+d.Detail(), "a\nb") {
			t.Errorf("diagnostic must not contain the secret, got: %s: %s", d.Summary(), d.Detail())
		}
	}
}

func TestProvider_Configure_ActiveDirectoryExplicitEmptyServerBlocksEnv(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvActiveDirectoryServer, "dc-env.example.test")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
		activeDirectory: &activeDirectoryCfgOptions{
			server: strPtr(""),
		},
	})
	ad := configuredAD(t, resp)
	if ad.Server != "" {
		t.Errorf("explicit empty server inherited env value %q", ad.Server)
	}
}

// TestProvider_Schema_ActiveDirectoryEmptyOptOut (#611) pins the
// ADR-0015 empty-string opt-out at the schema layer: server = "" and
// username = "" must validate (they block the WINDOWS_AD_* fallback in
// Configure), exactly like password = "" already could. The old
// LengthAtLeast(1) validators rejected "" before Configure ever saw it.
func TestProvider_Schema_ActiveDirectoryEmptyOptOut(t *testing.T) {
	p := &windowsProvider{}
	schemaResp := &provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, schemaResp)

	block, ok := schemaResp.Schema.Blocks["active_directory"]
	if !ok {
		t.Fatal("provider schema missing active_directory block")
	}
	adBlock, ok := block.(schema.SingleNestedBlock)
	if !ok {
		t.Fatalf("active_directory block is %T, want schema.SingleNestedBlock", block)
	}
	for _, tc := range []struct {
		name  string
		attr  string
		value types.String
	}{
		{"server empty string accepted (opt-out)", "server", types.StringValue("")},
		{"server null accepted (env fallback)", "server", types.StringNull()},
		{"server value accepted", "server", types.StringValue("dc01.example.test")},
		{"username empty string accepted (opt-out)", "username", types.StringValue("")},
		{"username null accepted (env fallback)", "username", types.StringNull()},
		{"username value accepted", "username", types.StringValue(`EXAMPLE\svc-terraform`)},
		{"password empty string accepted (opt-out)", "password", types.StringValue("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attr, ok := adBlock.Attributes[tc.attr]
			if !ok {
				t.Fatalf("active_directory block missing %q attribute", tc.attr)
			}
			strAttr, ok := attr.(schema.StringAttribute)
			if !ok {
				t.Fatalf("active_directory.%s is %T, want schema.StringAttribute", tc.attr, attr)
			}
			var diagsResp validator.StringResponse
			for _, v := range strAttr.Validators {
				v.ValidateString(context.Background(), validator.StringRequest{
					Path:        path.Root("active_directory").AtName(tc.attr),
					ConfigValue: tc.value,
				}, &diagsResp)
			}
			if diagsResp.Diagnostics.HasError() {
				t.Errorf("active_directory.%s = %v must validate, got: %v", tc.attr, tc.value, diagsResp.Diagnostics)
			}
		})
	}
}

// setADEnv sets the full WINDOWS_AD_* environment for the Configure
// matrix below.
func setADEnv(t *testing.T) {
	t.Helper()
	t.Setenv(winclient.EnvActiveDirectoryServer, "dc-env.example.test")
	t.Setenv(winclient.EnvActiveDirectoryUsername, "EXAMPLE\\svc-env")
	t.Setenv(winclient.EnvActiveDirectoryPassword, "env-secret")
}

// TestProvider_Configure_ActiveDirectoryAllEmptyOptOut (#611): a block
// with all three attributes explicitly \"\" resolves to no server and
// no credential even when WINDOWS_AD_* is fully set, and does not trip
// the username/password pairing check.
func TestProvider_Configure_ActiveDirectoryAllEmptyOptOut(t *testing.T) {
	clearProviderEnv(t)
	setADEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
		activeDirectory: &activeDirectoryCfgOptions{
			server:   strPtr(""),
			username: strPtr(""),
			password: strPtr(""),
		},
	})
	ad := configuredAD(t, resp)
	if ad.Server != "" || ad.Username != "" || ad.Password != "" {
		t.Errorf("all-empty block must opt out of every WINDOWS_AD_* fallback, got %+v", ad)
	}
}

// TestProvider_Configure_ActiveDirectoryServerOnlyWithEmptyCredential
// (#611): an explicit server paired with username = \"\"/password = \"\"
// inherits no credential from the environment (previously the env
// credential was silently paired with the explicit DC).
func TestProvider_Configure_ActiveDirectoryServerOnlyWithEmptyCredential(t *testing.T) {
	clearProviderEnv(t)
	setADEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
		activeDirectory: &activeDirectoryCfgOptions{
			server:   strPtr("dc-lab.example.test"),
			username: strPtr(""),
			password: strPtr(""),
		},
	})
	ad := configuredAD(t, resp)
	if ad.Server != "dc-lab.example.test" || ad.Username != "" || ad.Password != "" {
		t.Errorf("server-only block with empty credential must inherit no credential, got %+v", ad)
	}
}

// TestProvider_Configure_ActiveDirectoryEmptyBlockInheritsEnv (#611):
// an empty block {} (all attributes null) keeps today's documented
// environment inheritance.
func TestProvider_Configure_ActiveDirectoryEmptyBlockInheritsEnv(t *testing.T) {
	clearProviderEnv(t)
	setADEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:            strPtr("10.0.0.1"),
		username:        strPtr("admin"),
		password:        strPtr("secret"),
		hostKey:         strPtr(testHostKey(t)),
		activeDirectory: &activeDirectoryCfgOptions{},
	})
	ad := configuredAD(t, resp)
	want := winclient.ActiveDirectoryConfig{
		Server: "dc-env.example.test", Username: "EXAMPLE\\svc-env", Password: "env-secret",
	}
	if ad != want {
		t.Errorf("empty block must inherit WINDOWS_AD_* env, got %+v want %+v", ad, want)
	}
}

// TestProvider_Configure_ActiveDirectoryEmptyUsernameWithPassword (#611):
// the pairing rule still applies to resolved values — an explicit empty
// username with a real password is genuinely half-set and must fail,
// unlike the \"\"/\"\" pair which is a valid no-credential opt-out.
func TestProvider_Configure_ActiveDirectoryEmptyUsernameWithPassword(t *testing.T) {
	clearProviderEnv(t)

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
		activeDirectory: &activeDirectoryCfgOptions{
			username: strPtr(""),
			password: strPtr("ad-secret"),
		},
	})
	if !configureHasAttributeError(resp, "active_directory") {
		t.Errorf("expected pairing error on active_directory, got: %v", resp.Diagnostics)
	}
}

func TestProvider_Configure_ActiveDirectoryPartialEnvCredential(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv(winclient.EnvActiveDirectoryUsername, "EXAMPLE\\svc-env")

	resp := configureProvider(t, providerCfgOptions{
		host:     strPtr("10.0.0.1"),
		username: strPtr("admin"),
		password: strPtr("secret"),
		hostKey:  strPtr(testHostKey(t)),
	})
	if !configureHasAttributeError(resp, "active_directory") {
		t.Errorf("expected error on active_directory attribute, got: %v", resp.Diagnostics)
	}
}
