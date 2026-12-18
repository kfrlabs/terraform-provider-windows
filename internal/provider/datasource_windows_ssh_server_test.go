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
//	Schema       — 12 attributes present, none Required (singleton)
//	Configure    — nil / wrong-type / valid *winclient.Client
//	Read happy   — full TF mapping incl id "sshd", multi fingerprints
//	Read nil fps — nil HostKeyFingerprints lands as empty (not null) list
//	Read nil     — (nil, nil) surfaces a not_found Terraform error
//	Read errors  — not_found / permission / invalid_config / transport
//	Read no cli  — nil client → "Provider not configured"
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
		"host_key_fingerprints":   tftypes.List{ElementType: tftypes.String},
		"config_hash":             tftypes.String,
		"timeouts":                dsTimeoutsObjType(),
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
		if name == "host_key_fingerprints" {
			vals[name] = tftypes.NewValue(typ, []tftypes.Value{})
			continue
		}
		vals[name] = tftypes.NewValue(typ, nil)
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
		"service_state", "firewall_enabled", "host_key_fingerprints",
		"config_hash", "timeouts",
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
	live.HostKeyFingerprints = []string{"SHA256:abc123 (ED25519)", "SHA256:def456 (RSA)"}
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
	for i, want := range []string{"SHA256:abc123 (ED25519)", "SHA256:def456 (RSA)"} {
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
