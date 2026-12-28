// Package provider — unit tests for the windows_ssh_server data source.
//
// The data source is a singleton read-only view of the twin resource's
// state: it reuses the winclient.SSHServerClient Read path as-is (no new
// winclient file). The fakeSSHServerClient, okSSHServerState,
// deadlineSSHServerClient and evDiagSummaries helpers are defined in
// resource_windows_ssh_server_test.go (same package) and reused here.
//
// Edge cases covered:
//
//	Metadata     — returns "windows_ssh_server"
//	Schema       — 37 attributes present, none Required, all computed-only
//	              (except timeouts), none Sensitive, incl. nested
//	              sub-attributes (singleton)
//	Configure    — nil / wrong-type / valid *winclient.Client
//	Read happy   — full TF mapping incl id "sshd", multi fingerprints
//	Read gap5    — effective projection: gap-4 mirrors, subsystems, ALL
//	              Match blocks (incl. unmanaged), host_keys/public keys,
//	              authorized_keys(+paths), global_directives, effective_config
//	Read empty   — absent collections land as known [] / {} (never null)
//	Read nil fps — nil HostKeyFingerprints lands as empty (not null) list
//	Read nil     — (nil, nil) surfaces a not_found Terraform error with
//	              the windows_capability delegation hint
//	Read errors  — not_found / permission / invalid_config / transport
//	Read no cli  — nil client → "Provider not configured"
//	Read ro      — strictly read-only: one Read call, zero write calls
//	              (Create/Update/Delete) on happy and error paths
//	Read hk0     — host_keys element with bits=0 / empty path projects
//	              bits/path as null (shared resource helper rule)
//	Read hkpub   — host_public_keys is 1:1 with host_keys public_key
//	              values in order, including a known "" element for an
//	              empty .pub (flagged delta disposition)
//	Timeouts     — Read runs under timeouts.read deadline (issue #197)
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_ssh_server data source schema
// ---------------------------------------------------------------------------

func sshServerDSObjType() tftypes.Object {
	strList := tftypes.List{ElementType: tftypes.String}
	strMap := tftypes.Map{ElementType: tftypes.String}
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                      tftypes.String,
		"port":                    tftypes.Number,
		"password_authentication": tftypes.Bool,
		"pubkey_authentication":   tftypes.Bool,
		"permit_empty_passwords":  tftypes.Bool,
		"strict_modes":            tftypes.Bool,
		"service_startup":         tftypes.String,
		"service_state":           tftypes.String,
		"firewall_enabled":        tftypes.Bool,
		"authorized_keys":         strMap,
		"host_key_fingerprints":   strList,
		"config_hash":             tftypes.String,
		// Gap-4 mirrors.
		"kex_algorithms":         strList,
		"ciphers":                strList,
		"macs":                   strList,
		"host_key_algorithms":    strList,
		"authentication_methods": strList,
		"listen_addresses":       strList,
		"address_family":         tftypes.String,
		"protocol":               tftypes.String,
		"log_level":              tftypes.String,
		"syslog_facility":        tftypes.String,
		"max_auth_tries":         tftypes.Number,
		"max_sessions":           tftypes.Number,
		"max_startups":           tftypes.String,
		"login_grace_time":       tftypes.Number,
		"client_alive_interval":  tftypes.Number,
		"client_alive_count_max": tftypes.Number,
		"subsystems":             tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"name": tftypes.String, "command": tftypes.String}}},
		// Gap-3 views.
		"extra_config_lines": strList,
		"match_blocks":       tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"criteria": tftypes.String, "directives": strMap}}},
		// Gap-2 views.
		"host_keys":        tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"type": tftypes.String, "bits": tftypes.Number, "path": tftypes.String, "fingerprint": tftypes.String, "public_key": tftypes.String}}},
		"host_public_keys": strList,
		// Gap-5 views.
		"authorized_keys_paths": strMap,
		"global_directives":     strMap,
		"effective_config":      tftypes.String,
		"timeouts":              dsTimeoutsObjType(),
	}}
}

func sshServerDSSchema() datasourceschema.Schema {
	d := &windowsSSHServerDataSource{}
	sr := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, sr)
	return sr.Schema
}

func sshServerDSConfig() tfsdk.Config {
	schema := sshServerDSSchema()
	vals := map[string]tftypes.Value{"timeouts": dsNullTimeoutsValue()}
	for name, typ := range sshServerDSObjType().AttributeTypes {
		if name == "timeouts" {
			continue
		}
		switch typ.(type) {
		case tftypes.List:
			vals[name] = tftypes.NewValue(typ, []tftypes.Value{})
		case tftypes.Map:
			vals[name] = tftypes.NewValue(typ, map[string]tftypes.Value{})
		default:
			vals[name] = tftypes.NewValue(typ, nil)
		}
	}
	raw := tftypes.NewValue(sshServerDSObjType(), vals)
	return tfsdk.Config{Schema: schema, Raw: raw}
}

// ---------------------------------------------------------------------------
// Metadata / constructor
// ---------------------------------------------------------------------------

func TestSSHServerDS_Metadata(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ssh_server" {
		t.Errorf("TypeName = %q, want windows_ssh_server", resp.TypeName)
	}
}

func TestNewWindowsSSHServerDataSource_NotNil(t *testing.T) {
	if NewWindowsSSHServerDataSource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestSSHServerDS_Schema_Attributes(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	want := []string{
		"id", "port", "password_authentication", "pubkey_authentication",
		"permit_empty_passwords", "strict_modes", "service_startup",
		"service_state", "firewall_enabled", "authorized_keys",
		"host_key_fingerprints", "config_hash",
		"kex_algorithms", "ciphers", "macs", "host_key_algorithms",
		"authentication_methods", "listen_addresses", "address_family",
		"protocol", "log_level", "syslog_facility", "max_auth_tries",
		"max_sessions", "max_startups", "login_grace_time",
		"client_alive_interval", "client_alive_count_max", "subsystems",
		"extra_config_lines", "match_blocks", "host_keys", "host_public_keys",
		"authorized_keys_paths", "global_directives", "effective_config",
		"timeouts",
	}
	for _, k := range want {
		if _, ok := resp.Schema.Attributes[k]; !ok {
			t.Errorf("datasource schema missing attribute %q", k)
		}
	}
	if len(resp.Schema.Attributes) != len(want) {
		t.Errorf("datasource schema has %d attributes, want %d", len(resp.Schema.Attributes), len(want))
	}
}

// TestSSHServerDS_Schema_FirewallEnabledDescription pins review
// follow-up F5 (#688) on the twin data source: firewall_enabled=false
// also covers an interface-alias/security-scoped managed rule
// (presence requires the strict unscoped shape), and on the twin
// resource the diff/repair materialise only when firewall_enabled=true
// is declared.
func TestSSHServerDS_Schema_FirewallEnabledDescription(t *testing.T) {
	s := sshServerDSSchema()
	a, ok := s.Attributes["firewall_enabled"].(datasourceschema.BoolAttribute)
	if !ok {
		t.Fatalf("firewall_enabled: expected datasourceschema.BoolAttribute, got %T", s.Attributes["firewall_enabled"])
	}
	for _, frag := range []string{
		"Whether the managed inbound firewall rule for the effective port exists",
		"false also means the managed rule exists but is interface-alias or security scoped",
		"presence requires the strict unscoped shape (Any interface alias; NotRequired authentication/encryption with Any local/remote user and remote-machine principals)",
		"a rule scoped to a specific interface or to specific users/computers reads false",
		"On the twin resource, the resulting diff and repair materialise when firewall_enabled=true is declared",
		"when undeclared (Optional+Computed), the planned value comes from the refreshed state",
	} {
		if !strings.Contains(a.Description, frag) {
			t.Errorf("firewall_enabled Description must document %q (#688 F5), got %q", frag, a.Description)
		}
	}
	for _, frag := range []string{
		"`false` also means the managed rule exists but is interface-alias or security scoped",
		"presence requires the strict unscoped shape (`Any` interface alias; `NotRequired` authentication/encryption with `Any` local/remote user and remote-machine principals)",
		"a rule scoped to a specific interface or to specific users/computers reads `false`",
		"On the twin resource, the resulting diff and repair materialise when `firewall_enabled=true` is declared",
	} {
		if !strings.Contains(a.MarkdownDescription, frag) {
			t.Errorf("firewall_enabled MarkdownDescription must document %q (#688 F5), got %q", frag, a.MarkdownDescription)
		}
	}
}

func TestSSHServerDS_Schema_NoRequired(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	for k, attr := range resp.Schema.Attributes {
		type requiredChecker interface{ IsRequired() bool }
		if rc, ok := attr.(requiredChecker); ok && rc.IsRequired() {
			t.Errorf("ssh_server DS attribute %q is Required, but the singleton DS has no lookup keys", k)
		}
	}
}

// TestSSHServerDS_Schema_ComputedOnly pins the gap-5 read-only schema
// contract beyond NoRequired: every attribute except the framework
// timeouts block is computed-only (Computed, never Optional, never
// Required, never Sensitive) — including the nested sub-attributes of
// subsystems, match_blocks and host_keys. A stray Optional would let
// users set a value on a data source computed from the live host; a
// stray Sensitive would contradict the spec (sensitive=false on every
// attribute — sshd_config and .pub contents hold no credentials).
// (Plan modifiers have no surface on datasourceschema attributes at
// all — compile-time guarantee, not testable here.)
func TestSSHServerDS_Schema_ComputedOnly(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)

	type optionalChecker interface{ IsOptional() bool }
	type computedChecker interface{ IsComputed() bool }
	type requiredChecker interface{ IsRequired() bool }
	type sensitiveChecker interface{ IsSensitive() bool }

	assertComputedOnly := func(name string, attr datasourceschema.Attribute) {
		t.Helper()
		cc, ok := attr.(computedChecker)
		if !ok || !cc.IsComputed() {
			t.Errorf("ssh_server DS attribute %q must be Computed", name)
		}
		if oc, ok := attr.(optionalChecker); ok && oc.IsOptional() {
			t.Errorf("ssh_server DS attribute %q must not be Optional (read-only data source)", name)
		}
		if rc, ok := attr.(requiredChecker); ok && rc.IsRequired() {
			t.Errorf("ssh_server DS attribute %q must not be Required", name)
		}
		if sc, ok := attr.(sensitiveChecker); ok && sc.IsSensitive() {
			t.Errorf("ssh_server DS attribute %q must not be Sensitive (spec: sensitive=false everywhere)", name)
		}
	}

	for k, attr := range resp.Schema.Attributes {
		if k == "timeouts" {
			// Framework timeouts block: optional by design, no pin.
			continue
		}
		assertComputedOnly(k, attr)
		// Nested-object attributes carry their own computed-only
		// sub-attributes; pin those too.
		if nested, ok := attr.(datasourceschema.ListNestedAttribute); ok {
			for sub, subAttr := range nested.NestedObject.Attributes {
				assertComputedOnly(k+"."+sub, subAttr)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestSSHServerDS_Configure_Nil(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must not produce error: %v", resp.Diagnostics)
	}
	if d.ssh != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestSSHServerDS_Configure_WrongType(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong ProviderData type must produce error")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "Unexpected provider data type") {
		t.Errorf("unexpected summary: %q", resp.Diagnostics[0].Summary())
	}
}

func TestSSHServerDS_Configure_Valid(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if d.ssh == nil {
		t.Error("valid ProviderData must set the SSHServerClient")
	}
}

// ---------------------------------------------------------------------------
// Read — happy path: full TF mapping incl id synthesis and fingerprints
// ---------------------------------------------------------------------------

func TestSSHServerDS_Read_HappyPath(t *testing.T) {
	live := okSSHServerState()
	live.HostKeyFingerprints = []string{"SHA256:abc123", "SHA256:def456"}
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: live}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}
	if m.ID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id = %q, want %q", m.ID.ValueString(), winclient.SSHServerSingletonID)
	}
	if m.ID.ValueString() != "sshd" {
		t.Errorf("id = %q, want sshd", m.ID.ValueString())
	}
	if m.Port.ValueInt64() != 2222 {
		t.Errorf("port = %d, want 2222", m.Port.ValueInt64())
	}
	if !m.PasswordAuth.ValueBool() {
		t.Error("password_authentication should be true")
	}
	if !m.PubkeyAuth.ValueBool() {
		t.Error("pubkey_authentication should be true")
	}
	if m.PermitEmptyPasswords.ValueBool() {
		t.Error("permit_empty_passwords should be false")
	}
	if !m.StrictModes.ValueBool() {
		t.Error("strict_modes should be true")
	}
	if m.ServiceStartup.ValueString() != winclient.SSHServerStartupAutomatic {
		t.Errorf("service_startup = %q, want Automatic", m.ServiceStartup.ValueString())
	}
	if m.ServiceState.ValueString() != winclient.SSHServerStateRunning {
		t.Errorf("service_state = %q, want running", m.ServiceState.ValueString())
	}
	if !m.FirewallEnabled.ValueBool() {
		t.Error("firewall_enabled should be true")
	}
	fps := m.HostKeyFingerprints.Elements()
	if len(fps) != 2 {
		t.Fatalf("host_key_fingerprints has %d elements, want 2", len(fps))
	}
	for i, want := range []string{"SHA256:abc123", "SHA256:def456"} {
		s, ok := fps[i].(types.String)
		if !ok || s.ValueString() != want {
			t.Errorf("host_key_fingerprints[%d] = %v, want %q", i, fps[i], want)
		}
	}
	if m.ConfigHash.ValueString() != "deadbeef" {
		t.Errorf("config_hash = %q, want deadbeef", m.ConfigHash.ValueString())
	}
}

// TestSSHServerDS_Read_NilFingerprintsEmpty verifies a nil fingerprint
// slice lands as an empty (not null) list so plans stay stable.
func TestSSHServerDS_Read_NilFingerprintsEmpty(t *testing.T) {
	live := okSSHServerState()
	live.HostKeyFingerprints = nil
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: live}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}
	if m.HostKeyFingerprints.IsNull() {
		t.Error("host_key_fingerprints should be empty, not null")
	}
	if len(m.HostKeyFingerprints.Elements()) != 0 {
		t.Errorf("host_key_fingerprints has %d elements, want 0", len(m.HostKeyFingerprints.Elements()))
	}
}

// ---------------------------------------------------------------------------
// Read — gap-5 effective projection (ALL Match blocks, host keys, raw config)
// ---------------------------------------------------------------------------

// sshServerDSStringList extracts a types.List of strings for assertions.
func sshServerDSStringList(t *testing.T, name string, v types.List) []string {
	t.Helper()
	if v.IsNull() || v.IsUnknown() {
		t.Fatalf("%s must be a known list, got null/unknown", name)
	}
	out := []string{}
	for _, e := range v.Elements() {
		s, ok := e.(types.String)
		if !ok {
			t.Fatalf("%s element is %T, want types.String", name, e)
		}
		out = append(out, s.ValueString())
	}
	return out
}

// sshServerDSStringMap extracts a types.Map of strings for assertions.
func sshServerDSStringMap(t *testing.T, name string, v types.Map) map[string]string {
	t.Helper()
	if v.IsNull() || v.IsUnknown() {
		t.Fatalf("%s must be a known map, got null/unknown", name)
	}
	out := map[string]string{}
	for k, e := range v.Elements() {
		s, ok := e.(types.String)
		if !ok {
			t.Fatalf("%s[%q] is %T, want types.String", name, k, e)
		}
		out[k] = s.ValueString()
	}
	return out
}

func sshServerDSElementsEqual(t *testing.T, name string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %v, want %v", name, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s[%d] = %q, want %q", name, i, got[i], want[i])
		}
	}
}

// TestSSHServerDS_Read_EffectiveProjection pins the gap-5 datasource
// view: gap-4 mirrors, subsystems, ALL match blocks (managed +
// unmanaged, from AllMatchBlocks — not the resource's managed-only
// MatchBlocks), discovered host_keys/host_public_keys, managed
// authorized_keys + paths, global_directives and the raw
// effective_config.
func TestSSHServerDS_Read_EffectiveProjection(t *testing.T) {
	live := okSSHServerState()
	live.KexAlgorithms = []string{"curve25519-sha256", "diffie-hellman-group14-sha256"}
	live.Ciphers = []string{"aes256-gcm@openssh.com"}
	live.MACs = []string{"hmac-sha2-256"}
	live.HostKeyAlgorithms = []string{"ssh-ed25519", "rsa-sha2-512"}
	live.AuthenticationMethods = []string{"publickey", "publickey,password"}
	live.ListenAddresses = []string{"10.0.0.5", "10.0.0.6"}
	live.AddressFamily = "inet"
	live.Protocol = "2"
	live.LogLevel = "VERBOSE"
	live.SyslogFacility = "DAEMON"
	live.MaxAuthTries = 4
	live.MaxSessions = 7
	live.MaxStartups = "5:30:50"
	live.LoginGraceTime = 90
	live.ClientAliveInterval = 300
	live.ClientAliveCountMax = 2
	live.Subsystems = []winclient.SSHServerSubsystem{
		{Name: "sftp", Command: `sftp-server.exe`},
		{Name: "custom", Command: `pwsh -File C:\tools\sub.ps1`},
	}
	live.ExtraConfigLines = []string{"X11Forwarding yes"}
	// Resource view (managed only) has one block; the datasource view
	// (AllMatchBlocks) additionally carries the unmanaged block.
	live.MatchBlocks = []winclient.SSHServerMatchBlock{
		{Criteria: "Group administrators", Directives: map[string]string{"log_level": "VERBOSE"}},
	}
	live.AllMatchBlocks = []winclient.SSHServerMatchBlock{
		{Criteria: "Group administrators", Directives: map[string]string{"log_level": "VERBOSE"}},
		{Criteria: "User alice", Directives: map[string]string{"password_authentication": "no", "max_auth_tries": "2"}},
	}
	live.GlobalDirectives = map[string]string{"Port": "2222", "KexAlgorithms": "curve25519-sha256", "X-Custom": "kept"}
	live.EffectiveConfig = "Port 2222\nKexAlgorithms curve25519-sha256\nMatch User alice"
	live.HostKeys = []winclient.SSHServerHostKey{
		{Type: "ed25519", Bits: 256, Path: `C:\ProgramData\ssh\ssh_host_ed25519_key`, Fingerprint: "SHA256:abc123", PublicKey: "ssh-ed25519 AAAA host"},
	}
	live.HostPublicKeys = []string{"ssh-ed25519 AAAA host"}
	live.AuthorizedKeysPaths = map[string]string{"alice": `C:\ProgramData\ssh\administrators_authorized_keys`}

	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: live}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}

	// Gap-4 mirrors.
	sshServerDSElementsEqual(t, "kex_algorithms", sshServerDSStringList(t, "kex_algorithms", m.KexAlgorithms), live.KexAlgorithms)
	sshServerDSElementsEqual(t, "ciphers", sshServerDSStringList(t, "ciphers", m.Ciphers), live.Ciphers)
	sshServerDSElementsEqual(t, "macs", sshServerDSStringList(t, "macs", m.MACs), live.MACs)
	sshServerDSElementsEqual(t, "host_key_algorithms", sshServerDSStringList(t, "host_key_algorithms", m.HostKeyAlgorithms), live.HostKeyAlgorithms)
	sshServerDSElementsEqual(t, "authentication_methods", sshServerDSStringList(t, "authentication_methods", m.AuthenticationMethods), live.AuthenticationMethods)
	sshServerDSElementsEqual(t, "listen_addresses", sshServerDSStringList(t, "listen_addresses", m.ListenAddresses), live.ListenAddresses)
	for name, pair := range map[string][2]string{
		"address_family":  {m.AddressFamily.ValueString(), "inet"},
		"protocol":        {m.Protocol.ValueString(), "2"},
		"log_level":       {m.LogLevel.ValueString(), "VERBOSE"},
		"syslog_facility": {m.SyslogFacility.ValueString(), "DAEMON"},
		"max_startups":    {m.MaxStartups.ValueString(), "5:30:50"},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", name, pair[0], pair[1])
		}
	}
	for name, pair := range map[string][2]int64{
		"max_auth_tries":         {m.MaxAuthTries.ValueInt64(), 4},
		"max_sessions":           {m.MaxSessions.ValueInt64(), 7},
		"login_grace_time":       {m.LoginGraceTime.ValueInt64(), 90},
		"client_alive_interval":  {m.ClientAliveInterval.ValueInt64(), 300},
		"client_alive_count_max": {m.ClientAliveCountMax.ValueInt64(), 2},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %d, want %d", name, pair[0], pair[1])
		}
	}

	// Subsystems in file order.
	subs := []windowsSSHServerSubsystemModel{}
	if diags := m.Subsystems.ElementsAs(context.Background(), &subs, false); diags.HasError() {
		t.Fatalf("subsystems decode failed: %v", diags)
	}
	if len(subs) != 2 || subs[0].Name.ValueString() != "sftp" || subs[1].Name.ValueString() != "custom" {
		t.Errorf("subsystems = %+v, want sftp+custom in order", subs)
	}
	if len(subs) == 2 && subs[1].Command.ValueString() != `pwsh -File C:\tools\sub.ps1` {
		t.Errorf("subsystems[1].command = %q", subs[1].Command.ValueString())
	}

	sshServerDSElementsEqual(t, "extra_config_lines", sshServerDSStringList(t, "extra_config_lines", m.ExtraConfigLines), live.ExtraConfigLines)

	// Match blocks: ALL effective blocks (managed + unmanaged).
	blocks := []windowsSSHServerMatchBlockModel{}
	if diags := m.MatchBlocks.ElementsAs(context.Background(), &blocks, false); diags.HasError() {
		t.Fatalf("match_blocks decode failed: %v", diags)
	}
	if len(blocks) != 2 {
		t.Fatalf("match_blocks has %d blocks, want 2 (managed + unmanaged from AllMatchBlocks)", len(blocks))
	}
	if blocks[0].Criteria.ValueString() != "Group administrators" || blocks[1].Criteria.ValueString() != "User alice" {
		t.Errorf("match_blocks criteria = %q / %q, want managed then unmanaged", blocks[0].Criteria.ValueString(), blocks[1].Criteria.ValueString())
	}
	dir := sshServerDSStringMap(t, "match_blocks[1].directives", blocks[1].Directives)
	if dir["password_authentication"] != "no" || dir["max_auth_tries"] != "2" {
		t.Errorf("unmanaged match directives = %v", dir)
	}

	// Discovered host keys + public keys.
	hks := []windowsSSHServerHostKeyModel{}
	if diags := m.HostKeys.ElementsAs(context.Background(), &hks, false); diags.HasError() {
		t.Fatalf("host_keys decode failed: %v", diags)
	}
	if len(hks) != 1 {
		t.Fatalf("host_keys has %d elements, want 1", len(hks))
	}
	if hks[0].Type.ValueString() != "ed25519" || hks[0].Bits.ValueInt64() != 256 ||
		hks[0].Path.ValueString() != `C:\ProgramData\ssh\ssh_host_ed25519_key` ||
		hks[0].Fingerprint.ValueString() != "SHA256:abc123" ||
		hks[0].PublicKey.ValueString() != "ssh-ed25519 AAAA host" {
		t.Errorf("host_keys[0] = %+v", hks[0])
	}
	sshServerDSElementsEqual(t, "host_public_keys", sshServerDSStringList(t, "host_public_keys", m.HostPublicKeys), live.HostPublicKeys)

	// Managed authorized_keys + paths, global directives, raw config.
	ak := sshServerDSStringMap(t, "authorized_keys", m.AuthorizedKeys)
	if ak["alice"] != "ssh-ed25519 AAAA alice" {
		t.Errorf("authorized_keys = %v", ak)
	}
	akp := sshServerDSStringMap(t, "authorized_keys_paths", m.AuthorizedKeysPaths)
	if akp["alice"] != `C:\ProgramData\ssh\administrators_authorized_keys` {
		t.Errorf("authorized_keys_paths = %v", akp)
	}
	gd := sshServerDSStringMap(t, "global_directives", m.GlobalDirectives)
	if gd["Port"] != "2222" || gd["X-Custom"] != "kept" {
		t.Errorf("global_directives = %v", gd)
	}
	if m.EffectiveConfig.ValueString() != live.EffectiveConfig {
		t.Errorf("effective_config = %q, want %q", m.EffectiveConfig.ValueString(), live.EffectiveConfig)
	}
}

// TestSSHServerDS_Read_EmptyProjection pins the absent-collection
// semantics of the effective read: every list is a known empty list and
// every map a known empty map (never null), even when the winclient
// state carries only the delivered #515 surface.
func TestSSHServerDS_Read_EmptyProjection(t *testing.T) {
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: okSSHServerState()}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}
	for name, v := range map[string]types.List{
		"kex_algorithms":         m.KexAlgorithms,
		"ciphers":                m.Ciphers,
		"macs":                   m.MACs,
		"host_key_algorithms":    m.HostKeyAlgorithms,
		"authentication_methods": m.AuthenticationMethods,
		"listen_addresses":       m.ListenAddresses,
		"subsystems":             m.Subsystems,
		"extra_config_lines":     m.ExtraConfigLines,
		"match_blocks":           m.MatchBlocks,
		"host_keys":              m.HostKeys,
		"host_public_keys":       m.HostPublicKeys,
	} {
		if v.IsNull() || v.IsUnknown() {
			t.Errorf("%s must be a known empty list, got null/unknown", name)
		} else if len(v.Elements()) != 0 {
			t.Errorf("%s has %d elements, want 0", name, len(v.Elements()))
		}
	}
	for name, v := range map[string]types.Map{
		"authorized_keys_paths": m.AuthorizedKeysPaths,
		"global_directives":     m.GlobalDirectives,
	} {
		if v.IsNull() || v.IsUnknown() {
			t.Errorf("%s must be a known empty map, got null/unknown", name)
		} else if len(v.Elements()) != 0 {
			t.Errorf("%s has %d elements, want 0", name, len(v.Elements()))
		}
	}
	// okSSHServerState carries one managed key and no paths.
	ak := sshServerDSStringMap(t, "authorized_keys", m.AuthorizedKeys)
	if ak["alice"] != "ssh-ed25519 AAAA alice" {
		t.Errorf("authorized_keys = %v, want alice from the fake state", ak)
	}
	if m.EffectiveConfig.ValueString() != "" {
		t.Errorf("effective_config = %q, want empty for a state without raw config", m.EffectiveConfig.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read — not found: missing sshd surfaces a Terraform error
// ---------------------------------------------------------------------------

func TestSSHServerDS_Read_NilStateNotFound(t *testing.T) {
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: nil, readErr: nil}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error when sshd state is nil")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %q", resp.Diagnostics[0].Summary())
	}
	// Gap-1 delegation hint (consistency with the resource): the
	// detail names windows_capability and never-provisions semantics.
	detail := resp.Diagnostics[0].Detail()
	if !strings.Contains(detail, "windows_capability") || !strings.Contains(detail, "OpenSSH.Server~~~~0.0.1.0") {
		t.Errorf("not_found detail must carry the windows_capability delegation hint, got %q", detail)
	}
}

func TestSSHServerDS_Read_NotFoundError(t *testing.T) {
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{
		readErr: winclient.NewSSHServerError(winclient.SSHServerErrorNotFound, "sshd service missing", nil, nil),
	}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error from sshd-not-found")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %q", resp.Diagnostics[0].Summary())
	}
	// Typed not_found errors go through addSSHServerDiag: the detail
	// must carry the same windows_capability delegation hint as the
	// (nil, nil) path above.
	detail := resp.Diagnostics[0].Detail()
	if !strings.Contains(detail, "windows_capability") || !strings.Contains(detail, "OpenSSH.Server~~~~0.0.1.0") {
		t.Errorf("typed not_found detail must carry the windows_capability delegation hint, got %q", detail)
	}
}

// ---------------------------------------------------------------------------
// Read — other error kinds
// ---------------------------------------------------------------------------

func TestSSHServerDS_Read_PermissionError(t *testing.T) {
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{
		readErr: winclient.NewSSHServerError(winclient.SSHServerErrorPermission, "access denied", nil, nil),
	}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error from permission failure")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "Permission denied") {
		t.Errorf("unexpected summary: %q", resp.Diagnostics[0].Summary())
	}
}

func TestSSHServerDS_Read_InvalidConfigError(t *testing.T) {
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{
		readErr: winclient.NewSSHServerError(winclient.SSHServerErrorInvalidConfig, "bad directive", nil, nil),
	}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error from invalid config")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "Invalid sshd configuration") {
		t.Errorf("unexpected summary: %q", resp.Diagnostics[0].Summary())
	}
}

func TestSSHServerDS_Read_TransportError(t *testing.T) {
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{
		readErr: errors.New("SSH timeout"),
	}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error from transport failure")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "Error during windows_ssh_server") {
		t.Errorf("unexpected summary: %q", resp.Diagnostics[0].Summary())
	}
}

func TestSSHServerDS_Read_NoClient(t *testing.T) {
	d := &windowsSSHServerDataSource{}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error when provider is not configured")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "Provider not configured") {
		t.Errorf("unexpected summary: %q", resp.Diagnostics[0].Summary())
	}
}

// ---------------------------------------------------------------------------
// Read — bounded by timeouts.read (issue #197)
// ---------------------------------------------------------------------------

func TestSSHServerDS_Read_BoundedByTimeouts(t *testing.T) {
	// Pin the default value itself (10m, delivered #515/spec), not just
	// deadline plumbing — the table below compares against the const.
	if sshServerDSDefaultTimeout != 10*time.Minute {
		t.Fatalf("sshServerDSDefaultTimeout = %v, want 10m", sshServerDSDefaultTimeout)
	}
	ctx := context.Background()

	cases := []struct {
		name       string
		customRead string // empty = absent timeouts block (default)
		want       time.Duration
	}{
		{"default", "", sshServerDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := &fakeSSHServerClient{readOut: okSSHServerState()}
			fake := &deadlineSSHServerClient{
				fakeSSHServerClient: *base,
				deadlines:           map[string]time.Time{},
				has:                 map[string]bool{},
			}
			d := &windowsSSHServerDataSource{ssh: fake}
			cfg := sshServerDSConfig()
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
			d.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
			}
			if !fake.has["read"] {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound (issue #197)")
			}
			if remaining := time.Until(fake.deadlines["read"]); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — strictly read-only: no write calls on the twin client
// ---------------------------------------------------------------------------

// TestSSHServerDS_Read_ReadOnlyNoWriteCalls pins the data source
// contract: Read issues exactly one client Read and never Create,
// Update or Delete — on the happy path and on both error paths (typed
// not_found and the (nil, nil) branch) alike. The fake counters are
// the only observables needed; the production Read has no other
// client surface to call.
func TestSSHServerDS_Read_ReadOnlyNoWriteCalls(t *testing.T) {
	cases := []struct {
		name    string
		fake    *fakeSSHServerClient
		wantErr bool
	}{
		{
			name: "happy path",
			fake: &fakeSSHServerClient{readOut: okSSHServerState()},
		},
		{
			name: "not_found error",
			fake: &fakeSSHServerClient{
				readErr: winclient.NewSSHServerError(winclient.SSHServerErrorNotFound, "sshd service missing", nil, nil),
			},
			wantErr: true,
		},
		{
			name:    "(nil, nil) not-found",
			fake:    &fakeSSHServerClient{readOut: nil, readErr: nil},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &windowsSSHServerDataSource{ssh: tc.fake}
			cfg := sshServerDSConfig()
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

			d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

			if tc.wantErr && !resp.Diagnostics.HasError() {
				t.Fatal("expected error for not_found case")
			}
			if !tc.wantErr && resp.Diagnostics.HasError() {
				t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
			}
			if tc.fake.readCalls != 1 {
				t.Errorf("client Read calls = %d, want exactly 1", tc.fake.readCalls)
			}
			if tc.fake.createCalls != 0 || tc.fake.updateCalls != 0 || tc.fake.deleteCalls != 0 {
				t.Errorf("data source must never write: create=%d update=%d delete=%d, want all 0",
					tc.fake.createCalls, tc.fake.updateCalls, tc.fake.deleteCalls)
			}
		})
	}
}

// TestSSHServerDS_Read_HostKeyZeroBitsAndEmptyPath pins the shared
// host-key projection rule on the data source surface: a discovered
// key whose ssh-keygen -l parse yielded no bits (0) or no path ("")
// surfaces bits/path as null (not 0 / ""), while type, fingerprint
// and public_key pass through. The resource pins the same rule via
// sshServerHostKeysValue; this pins that the data source reuses it.
func TestSSHServerDS_Read_HostKeyZeroBitsAndEmptyPath(t *testing.T) {
	live := okSSHServerState()
	live.HostKeys = []winclient.SSHServerHostKey{
		{Type: "rsa", Bits: 0, Path: "", Fingerprint: "", PublicKey: "ssh-rsa AAAA host"},
	}
	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: live}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}
	hks := []windowsSSHServerHostKeyModel{}
	if diags := m.HostKeys.ElementsAs(context.Background(), &hks, false); diags.HasError() {
		t.Fatalf("host_keys decode failed: %v", diags)
	}
	if len(hks) != 1 {
		t.Fatalf("host_keys has %d elements, want 1", len(hks))
	}
	if !hks[0].Bits.IsNull() {
		t.Errorf("host_keys[0].bits = %v, want null for Bits=0", hks[0].Bits)
	}
	if !hks[0].Path.IsNull() {
		t.Errorf("host_keys[0].path = %v, want null for empty Path", hks[0].Path)
	}
	if hks[0].Type.ValueString() != "rsa" || hks[0].PublicKey.ValueString() != "ssh-rsa AAAA host" {
		t.Errorf("host_keys[0] = %+v, want type/public_key preserved", hks[0])
	}
}

// TestSSHServerDS_Read_AsWrittenViews pins the corrected datasource
// descriptions: global_directives keys are exposed exactly as
// written (no PascalCase canonicalization — a lowercase `port` key
// stays `port`), Match criteria are trimmed but interior whitespace
// is preserved as written, and only allowlist Match directives are
// exposed in directives (a non-allowlist directive in an unmanaged
// block never reaches the directives map — it stays visible only in
// effective_config). The same read keeps discovered host keys with
// their ssh-keygen -l bits (ed25519 = 256) on this surface.
func TestSSHServerDS_Read_AsWrittenViews(t *testing.T) {
	live := okSSHServerState()
	live.AllMatchBlocks = []winclient.SSHServerMatchBlock{
		{Criteria: "User  alice", Directives: map[string]string{"log_level": "VERBOSE"}},
	}
	live.GlobalDirectives = map[string]string{
		"port":          "2222",
		"kexalgorithms": "curve25519-sha256",
		"X-Custom":      "kept",
	}
	live.HostKeys = []winclient.SSHServerHostKey{
		{Type: "ed25519", Bits: 256, Path: `C:\ProgramData\ssh\ssh_host_ed25519_key`, Fingerprint: "SHA256:ed", PublicKey: "ssh-ed25519 AAAAed"},
	}
	live.EffectiveConfig = "port 2222\nMatch User  alice\n\tSomeUnknownDirective value"

	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: live}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}

	// Global directives: keys exactly as written, no canonicalization.
	gd := sshServerDSStringMap(t, "global_directives", m.GlobalDirectives)
	if gd["port"] != "2222" || gd["kexalgorithms"] != "curve25519-sha256" || gd["X-Custom"] != "kept" {
		t.Errorf("global_directives must expose keys as written, got %v", gd)
	}
	if _, ok := gd["Port"]; ok {
		t.Errorf("global_directives must not canonicalize `port` to `Port`, got %v", gd)
	}

	// Match blocks: all blocks surface; criteria interior whitespace
	// preserved; directives carry only the allowlist key.
	var blocks []windowsSSHServerMatchBlockModel
	if diags := m.MatchBlocks.ElementsAs(context.Background(), &blocks, false); diags.HasError() {
		t.Fatalf("match_blocks decode failed: %v", diags)
	}
	if len(blocks) != 1 {
		t.Fatalf("match_blocks has %d blocks, want 1", len(blocks))
	}
	if got := blocks[0].Criteria.ValueString(); got != "User  alice" {
		t.Errorf("criteria must preserve interior whitespace as written, got %q", got)
	}
	dir := map[string]string{}
	if diags := blocks[0].Directives.ElementsAs(context.Background(), &dir, false); diags.HasError() {
		t.Fatalf("directives decode failed: %v", diags)
	}
	if dir["log_level"] != "VERBOSE" || len(dir) != 1 {
		t.Errorf("directives must expose only allowlist keys, got %v", dir)
	}
	// The non-allowlist directive remains visible in effective_config.
	if m.EffectiveConfig.ValueString() != live.EffectiveConfig {
		t.Errorf("effective_config must carry the raw file verbatim, got %q", m.EffectiveConfig.ValueString())
	}

	// Discovered keys stay visible on the data source with observed bits.
	var hks []windowsSSHServerHostKeyModel
	if diags := m.HostKeys.ElementsAs(context.Background(), &hks, false); diags.HasError() {
		t.Fatalf("host_keys decode failed: %v", diags)
	}
	if len(hks) != 1 || hks[0].Bits.IsNull() || hks[0].Bits.ValueInt64() != 256 {
		t.Errorf("data source must report ed25519 bits as observed (256), got %+v", hks)
	}
}

// TestSSHServerDS_Read_HostPublicKeysOneToOneEmptyPublicKey pins the
// flagged host_public_keys delta disposition: host_public_keys is a
// 1:1 projection of the discovered host keys' public_key values, in
// host_keys order — including a known "" element for a discovered key
// whose .pub contents are empty (the ssh-keygen -l failure shape the
// winclient reports with an empty fingerprint/public_key). The schema
// description ("for every discovered host key, in the same order as
// host_keys") matches this implementation; the data source must not
// filter the empty element out or substitute null. The sibling
// host_keys entry likewise carries public_key as a known ""
// (sshServerHostKeysValueBits always uses StringValue for public_key,
// unlike bits/path which null on 0/"").
func TestSSHServerDS_Read_HostPublicKeysOneToOneEmptyPublicKey(t *testing.T) {
	live := okSSHServerState()
	live.HostKeys = []winclient.SSHServerHostKey{
		{Type: "ed25519", Bits: 256, Path: `C:\ProgramData\ssh\ssh_host_ed25519_key`, Fingerprint: "SHA256:ed", PublicKey: "ssh-ed25519 AAAAed host"},
		{Type: "rsa", Bits: 3072, Path: `C:\ProgramData\ssh\ssh_host_rsa_key`, Fingerprint: "", PublicKey: ""},
	}
	live.HostPublicKeys = []string{"ssh-ed25519 AAAAed host", ""}

	d := &windowsSSHServerDataSource{ssh: &fakeSSHServerClient{readOut: live}}
	cfg := sshServerDSConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}

	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state failed: %v", diags)
	}

	// 1:1 with host_keys order; the "" element is preserved verbatim
	// (known list of length 2 — not filtered, not null).
	got := sshServerDSStringList(t, "host_public_keys", m.HostPublicKeys)
	sshServerDSElementsEqual(t, "host_public_keys", got, []string{"ssh-ed25519 AAAAed host", ""})

	var hks []windowsSSHServerHostKeyModel
	if diags := m.HostKeys.ElementsAs(context.Background(), &hks, false); diags.HasError() {
		t.Fatalf("host_keys decode failed: %v", diags)
	}
	if len(hks) != 2 {
		t.Fatalf("host_keys has %d elements, want 2", len(hks))
	}
	if hks[0].PublicKey.ValueString() != got[0] || hks[1].PublicKey.ValueString() != got[1] {
		t.Errorf("host_public_keys must mirror host_keys public_key 1:1 in order: host_keys=%q/%q host_public_keys=%q/%q",
			hks[0].PublicKey.ValueString(), hks[1].PublicKey.ValueString(), got[0], got[1])
	}
	if hks[1].PublicKey.IsNull() || hks[1].PublicKey.IsUnknown() {
		t.Errorf("host_keys[1].public_key must be a known empty string, got %v", hks[1].PublicKey)
	}
}
