// Package provider — unit tests for the windows_ssh_server resource.
//
// These tests exercise the schema, validators, model projection and CRUD +
// ImportState handlers without SSH. A fakeSSHServerClient is injected into
// windowsSSHServerResource.ssh.
//
// Edge cases covered:
//
//	Metadata              — returns "windows_ssh_server"
//	Schema                — port range validator, startup/state OneOf,
//	                        authorized_keys Optional+Computed, fingerprints/
//	                        config_hash computed-only, id singleton
//	Input mapping         — null/unknown plan values stay unmanaged (nil)
//	Model mapping         — empty keys project to null, nil prints to empty
//	                        list, id anchored to "sshd"
//	Create (happy)        — forwards input, maps computed, id anchored
//	Create (no client)    — "Provider not configured" diagnostic
//	Create (errors)       — permission/invalid_config/not_found diagnostics
//	Read (happy)          — refreshes computed in place
//	Read (absent)         — (nil, nil) removes the resource from state
//	Read (error)          — diagnostic
//	Update (happy/error)  — in-place apply, id stable
//	Delete (with keys)    — clears managed keys first, then client Delete
//	Delete (no keys)      — no Update call, straight to Delete
//	Delete (not_found)    — idempotent, no diagnostic
//	Delete (clear fails)  — diagnostic, Delete not called
//	Delete (no client)    — "Provider not configured" diagnostic
//	ImportState (happy)   — only "sshd" accepted, live state adopted
//	ImportState (bad id)  — diagnostic error
//	ImportState (absent)  — diagnostic error, not RemoveResource
package provider

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeSSHServerClient
// ---------------------------------------------------------------------------

type fakeSSHServerClient struct {
	createOut *winclient.SSHServerState
	createErr error
	readOut   *winclient.SSHServerState
	readErr   error
	updateOut *winclient.SSHServerState
	updateErr error
	deleteErr error

	createIn    winclient.SSHServerInput
	updateIn    winclient.SSHServerInput
	createCalls int
	updateCalls int
	deleteCalls int
	readCalls   int
}

func (f *fakeSSHServerClient) Create(_ context.Context, in winclient.SSHServerInput) (*winclient.SSHServerState, error) {
	f.createIn = in
	f.createCalls++
	return f.createOut, f.createErr
}

func (f *fakeSSHServerClient) Read(_ context.Context) (*winclient.SSHServerState, error) {
	f.readCalls++
	return f.readOut, f.readErr
}

func (f *fakeSSHServerClient) Update(_ context.Context, in winclient.SSHServerInput) (*winclient.SSHServerState, error) {
	f.updateIn = in
	f.updateCalls++
	return f.updateOut, f.updateErr
}

func (f *fakeSSHServerClient) Delete(_ context.Context) error {
	f.deleteCalls++
	return f.deleteErr
}

func okSSHServerState() *winclient.SSHServerState {
	return &winclient.SSHServerState{
		ID:                     winclient.SSHServerSingletonID,
		Port:                   2222,
		PasswordAuthentication: true,
		PubkeyAuthentication:   true,
		PermitEmptyPasswords:   false,
		StrictModes:            true,
		ServiceStartup:         winclient.SSHServerStartupAutomatic,
		ServiceState:           winclient.SSHServerStateRunning,
		FirewallEnabled:        true,
		AuthorizedKeys:         map[string]string{"alice": "ssh-ed25519 AAAA alice"},
		HostKeyFingerprints:    []string{"SHA256:abc123 (ED25519)"},
		ConfigHash:             "deadbeef",
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_ssh_server schema
// ---------------------------------------------------------------------------

func sshServerTestSchema(ctx context.Context) schema.Schema {
	r := &windowsSSHServerResource{}
	req := resource.SchemaRequest{}
	resp := &resource.SchemaResponse{}
	r.Schema(ctx, req, resp)
	return resp.Schema
}

func sshServerObjType() tftypes.Object {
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
		"authorized_keys":         tftypes.Map{ElementType: tftypes.String},
		"host_key_fingerprints":   tftypes.List{ElementType: tftypes.String},
		"config_hash":             tftypes.String,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func sshServerNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func sshServerKeysValue(t *testing.T, m map[string]string) tftypes.Value {
	t.Helper()
	if m == nil {
		return tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, nil)
	}
	vals := make(map[string]tftypes.Value, len(m))
	for k, v := range m {
		vals[k] = tftypes.NewValue(tftypes.String, v)
	}
	return tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, vals)
}

func sshServerObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                      tftypes.NewValue(tftypes.String, nil),
		"port":                    tftypes.NewValue(tftypes.Number, nil),
		"password_authentication": tftypes.NewValue(tftypes.Bool, nil),
		"pubkey_authentication":   tftypes.NewValue(tftypes.Bool, nil),
		"permit_empty_passwords":  tftypes.NewValue(tftypes.Bool, nil),
		"strict_modes":            tftypes.NewValue(tftypes.Bool, nil),
		"service_startup":         tftypes.NewValue(tftypes.String, nil),
		"service_state":           tftypes.NewValue(tftypes.String, nil),
		"firewall_enabled":        tftypes.NewValue(tftypes.Bool, nil),
		"authorized_keys":         tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, nil),
		"host_key_fingerprints":   tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
		"config_hash":             tftypes.NewValue(tftypes.String, nil),
		"timeouts":                sshServerNullTimeoutsValue(),
	}
}

func sshServerObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	base := sshServerObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(sshServerObjType(), base)
}

func sshServerState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	return tfsdk.State{Raw: sshServerObj(t, overrides), Schema: sshServerTestSchema(context.Background())}
}

func sshServerPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	return tfsdk.Plan{Raw: sshServerObj(t, overrides), Schema: sshServerTestSchema(context.Background())}
}

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_Metadata(t *testing.T) {
	r := &windowsSSHServerResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_ssh_server" {
		t.Errorf("TypeName = %q, want windows_ssh_server", resp.TypeName)
	}
}

func TestWindowsSSHServerResource_Schema(t *testing.T) {
	s := sshServerTestSchema(context.Background())
	for _, name := range []string{
		"id", "port", "password_authentication", "pubkey_authentication",
		"permit_empty_passwords", "strict_modes", "service_startup",
		"service_state", "firewall_enabled", "authorized_keys",
		"host_key_fingerprints", "config_hash", "timeouts",
	} {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}
	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Optional || idAttr.Required {
		t.Error("id must be computed only")
	}
	portAttr, ok := s.Attributes["port"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("expected schema.Int64Attribute, got %T", s.Attributes["port"])
	}
	if !portAttr.Optional || !portAttr.Computed {
		t.Error("port must be Optional+Computed")
	}
	if len(portAttr.Validators) == 0 {
		t.Error("port must carry the 1..65535 range validator")
	}
	for _, n := range []string{"service_startup", "service_state"} {
		a, ok := s.Attributes[n].(schema.StringAttribute)
		if !ok {
			t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes[n])
		}
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed", n)
		}
		if len(a.Validators) == 0 {
			t.Errorf("%s must carry the OneOf validator", n)
		}
	}
	keysAttr, ok := s.Attributes["authorized_keys"].(schema.MapAttribute)
	if !ok {
		t.Fatalf("expected schema.MapAttribute, got %T", s.Attributes["authorized_keys"])
	}
	if !keysAttr.Optional || !keysAttr.Computed {
		t.Error("authorized_keys must be Optional+Computed")
	}
	fpAttr, ok := s.Attributes["host_key_fingerprints"].(schema.ListAttribute)
	if !ok {
		t.Fatalf("expected schema.ListAttribute, got %T", s.Attributes["host_key_fingerprints"])
	}
	if !fpAttr.Computed || fpAttr.Optional || fpAttr.Required {
		t.Error("host_key_fingerprints must be computed only")
	}
	hashAttr, ok := s.Attributes["config_hash"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["config_hash"])
	}
	if !hashAttr.Computed || hashAttr.Optional || hashAttr.Required {
		t.Error("config_hash must be computed only")
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema missing timeouts block")
	}
}

func TestWindowsSSHServerResource_PortValidator(t *testing.T) {
	s := sshServerTestSchema(context.Background())
	portAttr, ok := s.Attributes["port"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("port attribute is not an Int64Attribute")
	}
	for _, tc := range []struct {
		val     types.Int64
		wantErr bool
	}{
		{types.Int64Value(22), false},
		{types.Int64Value(2222), false},
		{types.Int64Value(65535), false},
		{types.Int64Value(0), true},
		{types.Int64Value(70000), true},
		{types.Int64Null(), false},
		{types.Int64Unknown(), false},
	} {
		resp := &validator.Int64Response{}
		for _, v := range portAttr.Validators {
			v.ValidateInt64(context.Background(), validator.Int64Request{
				Path: path.Root("port"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("port %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestWindowsSSHServerResource_StartupStateValidators(t *testing.T) {
	s := sshServerTestSchema(context.Background())
	startupAttr, ok := s.Attributes["service_startup"].(schema.StringAttribute)
	if !ok {
		t.Fatal("service_startup attribute is not a StringAttribute")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("Automatic"), false},
		{types.StringValue("Manual"), false},
		{types.StringValue("Disabled"), false},
		{types.StringValue("Auto"), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		for _, v := range startupAttr.Validators {
			v.ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root("service_startup"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("service_startup %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
	stateAttr, ok := s.Attributes["service_state"].(schema.StringAttribute)
	if !ok {
		t.Fatal("service_state attribute is not a StringAttribute")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("running"), false},
		{types.StringValue("stopped"), false},
		{types.StringValue("Running"), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		for _, v := range stateAttr.Validators {
			v.ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root("service_state"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("service_state %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_Configure(t *testing.T) {
	r := &windowsSSHServerResource{}
	req := resource.ConfigureRequest{ProviderData: nil}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("nil ProviderData must not error: %v", resp.Diagnostics)
	}
	if r.ssh != nil {
		t.Error("nil ProviderData must leave the client unset")
	}

	r2 := &windowsSSHServerResource{}
	resp2 := &resource.ConfigureResponse{}
	r2.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "nope"}, resp2)
	if !resp2.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must error")
	}

	c, err := winclient.New(winclient.Config{
		Host: "win01", Username: "u", Password: "p",
		InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r3 := &windowsSSHServerResource{}
	resp3 := &resource.ConfigureResponse{}
	r3.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("valid ProviderData must not error: %v", resp3.Diagnostics)
	}
	if r3.ssh == nil {
		t.Error("valid ProviderData must set the client")
	}
}

// ---------------------------------------------------------------------------
// Input / model mapping
// ---------------------------------------------------------------------------

func TestSSHServerInputFromPlan_NullAndUnknownSkip(t *testing.T) {
	m := windowsSSHServerModel{
		Port:                 types.Int64Null(),
		PasswordAuth:         types.BoolUnknown(),
		PubkeyAuth:           types.BoolNull(),
		PermitEmptyPasswords: types.BoolNull(),
		StrictModes:          types.BoolNull(),
		ServiceStartup:       types.StringNull(),
		ServiceState:         types.StringUnknown(),
		FirewallEnabled:      types.BoolNull(),
		AuthorizedKeys:       types.MapNull(types.StringType),
	}
	var diags diag.Diagnostics
	in := sshServerInputFromPlan(context.Background(), m, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.Port != nil || in.PasswordAuthentication != nil || in.PubkeyAuthentication != nil ||
		in.PermitEmptyPasswords != nil || in.StrictModes != nil || in.ServiceStartup != "" ||
		in.ServiceState != "" || in.FirewallEnabled != nil || in.AuthorizedKeys != nil {
		t.Errorf("null/unknown attributes must stay unmanaged, got %+v", in)
	}
}

func TestSSHServerInputFromPlan_ValuesForwarded(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics
	plan := windowsSSHServerModel{
		Port:                 types.Int64Value(2222),
		PasswordAuth:         types.BoolValue(true),
		PubkeyAuth:           types.BoolValue(true),
		PermitEmptyPasswords: types.BoolValue(false),
		StrictModes:          types.BoolValue(true),
		ServiceStartup:       types.StringValue("Manual"),
		ServiceState:         types.StringValue("stopped"),
		FirewallEnabled:      types.BoolValue(true),
	}
	keys, d := types.MapValueFrom(ctx, types.StringType, map[string]string{"alice": "ssh-ed25519 AAAA"})
	diags.Append(d...)
	plan.AuthorizedKeys = keys
	in := sshServerInputFromPlan(ctx, plan, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.Port == nil || *in.Port != 2222 {
		t.Errorf("port = %+v, want 2222", in.Port)
	}
	if in.ServiceStartup != "Manual" || in.ServiceState != "stopped" {
		t.Errorf("startup/state = %q/%q", in.ServiceStartup, in.ServiceState)
	}
	if in.AuthorizedKeys["alice"] != "ssh-ed25519 AAAA" {
		t.Errorf("authorized_keys = %+v", in.AuthorizedKeys)
	}
}

func TestSSHServerModelFromState_EmptyKeysAndNilPrints(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics
	st := okSSHServerState()
	st.AuthorizedKeys = map[string]string{}
	st.HostKeyFingerprints = nil
	m := sshServerModelFromState(ctx, st, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if !m.AuthorizedKeys.IsNull() {
		t.Error("empty authorized_keys must project to null")
	}
	if m.HostKeyFingerprints.IsNull() || len(m.HostKeyFingerprints.Elements()) != 0 {
		t.Errorf("nil fingerprints must project to an empty list, got %v", m.HostKeyFingerprints)
	}
	if m.ID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id = %q, want singleton %q", m.ID.ValueString(), winclient.SSHServerSingletonID)
	}
	if m.ConfigHash.ValueString() != "deadbeef" {
		t.Errorf("config_hash = %q", m.ConfigHash.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Diagnostics mapping
// ---------------------------------------------------------------------------

func TestAddSSHServerDiag_Kinds(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"permission", winclient.NewSSHServerError(winclient.SSHServerErrorPermission, "denied", nil, nil), "Permission denied"},
		{"invalid_config", winclient.NewSSHServerError(winclient.SSHServerErrorInvalidConfig, "bad", nil, nil), "Invalid sshd configuration"},
		{"not_found", winclient.NewSSHServerError(winclient.SSHServerErrorNotFound, "gone", nil, nil), "not found"},
		{"unknown", winclient.NewSSHServerError(winclient.SSHServerErrorUnknown, "boom", nil, nil), "Error during windows_ssh_server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diags diag.Diagnostics
			addSSHServerDiag(&diags, "Create", tc.err)
			if !diags.HasError() {
				t.Fatal("expected an error diagnostic")
			}
			if !strings.Contains(diags[0].Summary(), tc.want) && !strings.Contains(diags[0].Detail(), tc.want) &&
				!strings.Contains(strings.ToLower(diags[0].Summary()+diags[0].Detail()), strings.ToLower(tc.want)) {
				t.Errorf("diagnostic must mention %q, got %v", tc.want, fpDiagSummaries(diags))
			}
		})
	}
}

func TestAddSSHServerDiag_PlainError(t *testing.T) {
	var diags diag.Diagnostics
	addSSHServerDiag(&diags, "Read", context.DeadlineExceeded)
	if !diags.HasError() {
		t.Fatal("expected an error diagnostic for a non-typed error")
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_CreateHappy(t *testing.T) {
	live := okSSHServerState()
	fc := &fakeSSHServerClient{createOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.CreateRequest{Plan: sshServerPlan(t, map[string]tftypes.Value{
		"port":            tftypes.NewValue(tftypes.Number, 2222),
		"service_startup": tftypes.NewValue(tftypes.String, "Automatic"),
	})}
	resp := &resource.CreateResponse{State: sshServerState(t, nil)}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.createIn.Port == nil || *fc.createIn.Port != 2222 {
		t.Errorf("Create port = %+v, want 2222", fc.createIn.Port)
	}
	if fc.createIn.ServiceStartup != "Automatic" {
		t.Errorf("Create startup = %q", fc.createIn.ServiceStartup)
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.ID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id = %q, want singleton %q", m.ID.ValueString(), winclient.SSHServerSingletonID)
	}
	if m.Port.ValueInt64() != 2222 {
		t.Errorf("port = %d, want 2222 (live value)", m.Port.ValueInt64())
	}
	if m.AuthorizedKeys.IsNull() {
		t.Error("authorized_keys must be set from the live state")
	}
	if m.ConfigHash.ValueString() != "deadbeef" {
		t.Errorf("config_hash = %q", m.ConfigHash.ValueString())
	}
}

func TestWindowsSSHServerResource_CreateNoClient(t *testing.T) {
	r := &windowsSSHServerResource{}
	req := resource.CreateRequest{Plan: sshServerPlan(t, nil)}
	resp := &resource.CreateResponse{State: sshServerState(t, nil)}
	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected Provider not configured diagnostic")
	}
}

func TestWindowsSSHServerResource_CreateErrorKinds(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"permission", winclient.NewSSHServerError(winclient.SSHServerErrorPermission, "denied", nil, nil), "Permission"},
		{"invalid", winclient.NewSSHServerError(winclient.SSHServerErrorInvalidConfig, "bad", nil, nil), "Invalid"},
		{"not_found", winclient.NewSSHServerError(winclient.SSHServerErrorNotFound, "gone", nil, nil), "not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakeSSHServerClient{createErr: tc.err}
			r := &windowsSSHServerResource{ssh: fc}
			req := resource.CreateRequest{Plan: sshServerPlan(t, nil)}
			resp := &resource.CreateResponse{State: sshServerState(t, nil)}
			r.Create(context.Background(), req, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diagnostic when Create fails")
			}
			joined := strings.Join(fpDiagSummaries(resp.Diagnostics), " ")
			if !strings.Contains(strings.ToLower(joined), strings.ToLower(tc.want)) {
				t.Errorf("diagnostic must mention %q, got %v", tc.want, fpDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_ReadHappy(t *testing.T) {
	live := okSSHServerState()
	live.StrictModes = false
	fc := &fakeSSHServerClient{readOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.ReadRequest{State: sshServerState(t, nil)}
	resp := &resource.ReadResponse{State: sshServerState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.StrictModes.ValueBool() {
		t.Error("strict_modes must refresh to the drifted live value false")
	}
	if m.ID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id = %q", m.ID.ValueString())
	}
}

func TestWindowsSSHServerResource_ReadAbsentRemovesResource(t *testing.T) {
	fc := &fakeSSHServerClient{readOut: nil, readErr: nil}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.ReadRequest{State: sshServerState(t, nil)}
	resp := &resource.ReadResponse{State: sshServerState(t, nil)}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error on absent sshd: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state should be null (RemoveResource) when sshd is absent")
	}
}

func TestWindowsSSHServerResource_ReadError(t *testing.T) {
	fc := &fakeSSHServerClient{
		readErr: winclient.NewSSHServerError(winclient.SSHServerErrorUnknown, "boom", nil, nil),
	}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.ReadRequest{State: sshServerState(t, nil)}
	resp := &resource.ReadResponse{State: sshServerState(t, nil)}
	r.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Read fails")
	}
}

func TestWindowsSSHServerResource_ReadNoClient(t *testing.T) {
	r := &windowsSSHServerResource{}
	req := resource.ReadRequest{State: sshServerState(t, nil)}
	resp := &resource.ReadResponse{State: sshServerState(t, nil)}
	r.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected Provider not configured diagnostic")
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_UpdateHappy(t *testing.T) {
	live := okSSHServerState()
	live.StrictModes = false
	fc := &fakeSSHServerClient{updateOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.UpdateRequest{
		Plan: sshServerPlan(t, map[string]tftypes.Value{
			"strict_modes": tftypes.NewValue(tftypes.Bool, false),
		}),
		State: sshServerState(t, nil),
	}
	resp := &resource.UpdateResponse{State: sshServerState(t, nil)}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.updateIn.StrictModes == nil || *fc.updateIn.StrictModes {
		t.Errorf("Update strict_modes = %+v, want false", fc.updateIn.StrictModes)
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.ID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id must stay the singleton, got %q", m.ID.ValueString())
	}
	if m.StrictModes.ValueBool() {
		t.Error("strict_modes must refresh from the live state")
	}
}

func TestWindowsSSHServerResource_UpdateError(t *testing.T) {
	fc := &fakeSSHServerClient{
		updateErr: winclient.NewSSHServerError(winclient.SSHServerErrorInvalidConfig, "sshd -t rejected", nil, nil),
	}
	r := &windowsSSHServerResource{ssh: fc}
	req := resource.UpdateRequest{
		Plan:  sshServerPlan(t, nil),
		State: sshServerState(t, nil),
	}
	resp := &resource.UpdateResponse{State: sshServerState(t, nil)}
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Update fails")
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_DeleteWithKeysClearsFirst(t *testing.T) {
	cleared := okSSHServerState()
	cleared.AuthorizedKeys = map[string]string{}
	fc := &fakeSSHServerClient{updateOut: cleared}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.DeleteRequest{State: sshServerState(t, map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, winclient.SSHServerSingletonID),
		"authorized_keys": sshServerKeysValue(t, map[string]string{"alice": "ssh-ed25519 AAAA alice"}),
	})}
	resp := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.updateCalls != 1 {
		t.Fatalf("managed keys must be cleared via Update first, got %d calls", fc.updateCalls)
	}
	if len(fc.updateIn.AuthorizedKeys) != 1 || fc.updateIn.AuthorizedKeys["alice"] != "" {
		t.Errorf("clear map = %+v, want alice->empty", fc.updateIn.AuthorizedKeys)
	}
	if fc.deleteCalls != 1 {
		t.Errorf("client Delete must follow the key clear, got %d calls", fc.deleteCalls)
	}
}

func TestWindowsSSHServerResource_DeleteNoKeysSkipsUpdate(t *testing.T) {
	fc := &fakeSSHServerClient{}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.DeleteRequest{State: sshServerState(t, map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, winclient.SSHServerSingletonID),
	})}
	resp := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.updateCalls != 0 {
		t.Error("no managed keys: Update must not be called")
	}
	if fc.deleteCalls != 1 {
		t.Errorf("client Delete must be called once, got %d", fc.deleteCalls)
	}
}

func TestWindowsSSHServerResource_DeleteNotFoundIsIdempotent(t *testing.T) {
	fc := &fakeSSHServerClient{
		deleteErr: winclient.NewSSHServerError(winclient.SSHServerErrorNotFound, "gone", nil, nil),
	}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.DeleteRequest{State: sshServerState(t, nil)}
	resp := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("absent sshd must not error on Delete: %v", fpDiagSummaries(resp.Diagnostics))
	}
}

func TestWindowsSSHServerResource_DeleteClearFailureErrors(t *testing.T) {
	fc := &fakeSSHServerClient{
		updateErr: winclient.NewSSHServerError(winclient.SSHServerErrorPermission, "denied", nil, nil),
	}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.DeleteRequest{State: sshServerState(t, map[string]tftypes.Value{
		"authorized_keys": sshServerKeysValue(t, map[string]string{"alice": "ssh-ed25519 AAAA"}),
	})}
	resp := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when the key clear fails")
	}
	if fc.deleteCalls != 0 {
		t.Error("client Delete must not run after a failed key clear")
	}
}

func TestWindowsSSHServerResource_DeleteError(t *testing.T) {
	fc := &fakeSSHServerClient{
		deleteErr: winclient.NewSSHServerError(winclient.SSHServerErrorUnknown, "boom", nil, nil),
	}
	r := &windowsSSHServerResource{ssh: fc}
	req := resource.DeleteRequest{State: sshServerState(t, nil)}
	resp := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Delete fails")
	}
}

func TestWindowsSSHServerResource_DeleteNoClient(t *testing.T) {
	r := &windowsSSHServerResource{}
	req := resource.DeleteRequest{State: sshServerState(t, nil)}
	resp := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected Provider not configured diagnostic")
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_ImportStateHappy(t *testing.T) {
	live := okSSHServerState()
	fc := &fakeSSHServerClient{readOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.ImportStateRequest{ID: winclient.SSHServerSingletonID}
	resp := &resource.ImportStateResponse{State: sshServerState(t, nil)}
	r.ImportState(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Import diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.ID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id = %q, want singleton %q", m.ID.ValueString(), winclient.SSHServerSingletonID)
	}
	if m.Port.ValueInt64() != 2222 {
		t.Errorf("port = %d, want live 2222", m.Port.ValueInt64())
	}
}

func TestWindowsSSHServerResource_ImportStateBadID(t *testing.T) {
	r := &windowsSSHServerResource{ssh: &fakeSSHServerClient{readOut: okSSHServerState()}}
	req := resource.ImportStateRequest{ID: "windows_sshd"}
	resp := &resource.ImportStateResponse{State: sshServerState(t, nil)}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("non-singleton import ID must error")
	}
	joined := strings.Join(fpDiagSummaries(resp.Diagnostics), " ")
	if !strings.Contains(joined, "sshd") {
		t.Errorf("diagnostic must name the singleton id, got %v", fpDiagSummaries(resp.Diagnostics))
	}
}

func TestWindowsSSHServerResource_ImportStateAbsentErrors(t *testing.T) {
	fc := &fakeSSHServerClient{readOut: nil, readErr: nil}
	r := &windowsSSHServerResource{ssh: fc}
	req := resource.ImportStateRequest{ID: winclient.SSHServerSingletonID}
	resp := &resource.ImportStateResponse{State: sshServerState(t, nil)}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("import of absent sshd must error, not RemoveResource")
	}
}

func TestWindowsSSHServerResource_ImportStateReadError(t *testing.T) {
	fc := &fakeSSHServerClient{
		readErr: winclient.NewSSHServerError(winclient.SSHServerErrorPermission, "denied", nil, nil),
	}
	r := &windowsSSHServerResource{ssh: fc}
	req := resource.ImportStateRequest{ID: winclient.SSHServerSingletonID}
	resp := &resource.ImportStateResponse{State: sshServerState(t, nil)}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when the import read fails")
	}
}

func TestWindowsSSHServerResource_ImportStateNoClient(t *testing.T) {
	r := &windowsSSHServerResource{}
	req := resource.ImportStateRequest{ID: winclient.SSHServerSingletonID}
	resp := &resource.ImportStateResponse{State: sshServerState(t, nil)}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected Provider not configured diagnostic")
	}
}

// ---------------------------------------------------------------------------
// HIGH 1 — authoritative authorized_keys: dropping a user removes its keys
// ---------------------------------------------------------------------------

func TestWindowsSSHServerResource_UpdateRemovesDroppedUsers(t *testing.T) {
	live := okSSHServerState()
	live.AuthorizedKeys = map[string]string{"alice": "ssh-ed25519 AAAA alice"}
	fc := &fakeSSHServerClient{updateOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.UpdateRequest{
		Plan: sshServerPlan(t, map[string]tftypes.Value{
			"authorized_keys": sshServerKeysValue(t, map[string]string{"alice": "ssh-ed25519 AAAA alice"}),
		}),
		State: sshServerState(t, map[string]tftypes.Value{
			"authorized_keys": sshServerKeysValue(t, map[string]string{
				"alice": "ssh-ed25519 AAAA alice",
				"bob":   "ssh-ed25519 BBBB bob",
			}),
		}),
	}
	resp := &resource.UpdateResponse{State: sshServerState(t, nil)}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.updateIn.AuthorizedKeys["alice"] != "ssh-ed25519 AAAA alice" {
		t.Errorf("kept user must be forwarded verbatim, got %+v", fc.updateIn.AuthorizedKeys)
	}
	if v, ok := fc.updateIn.AuthorizedKeys["bob"]; !ok || v != "" {
		t.Errorf("dropped user must be sent as an explicit empty entry, got %+v", fc.updateIn.AuthorizedKeys)
	}
}

func TestWindowsSSHServerResource_UpdateNullPlanKeysLeavesUntouched(t *testing.T) {
	live := okSSHServerState()
	fc := &fakeSSHServerClient{updateOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.UpdateRequest{
		Plan: sshServerPlan(t, map[string]tftypes.Value{
			"strict_modes": tftypes.NewValue(tftypes.Bool, false),
		}),
		State: sshServerState(t, map[string]tftypes.Value{
			"authorized_keys": sshServerKeysValue(t, map[string]string{"alice": "ssh-ed25519 AAAA alice"}),
		}),
	}
	resp := &resource.UpdateResponse{State: sshServerState(t, nil)}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.updateIn.AuthorizedKeys != nil {
		t.Errorf("null plan map must stay nil (untouched), got %+v", fc.updateIn.AuthorizedKeys)
	}
}

// ---------------------------------------------------------------------------
// MEDIUM 2 — timeouts block honored on every operation
// ---------------------------------------------------------------------------

// sshServerTimeoutsValue builds a timeouts.Value carrying per-op durations,
// reusing the schema's attribute types so the value matches what the
// framework decodes.
func sshServerTimeoutsValue(t *testing.T, vals map[string]string) timeouts.Value {
	t.Helper()
	attrTypes := map[string]attr.Type{
		"create": types.StringType,
		"read":   types.StringType,
		"update": types.StringType,
		"delete": types.StringType,
	}
	attrVals := map[string]attr.Value{
		"create": types.StringNull(),
		"read":   types.StringNull(),
		"update": types.StringNull(),
		"delete": types.StringNull(),
	}
	for k, v := range vals {
		attrVals[k] = types.StringValue(v)
	}
	obj, diags := types.ObjectValue(attrTypes, attrVals)
	if diags.HasError() {
		t.Fatalf("ObjectValue: %v", diags)
	}
	return timeouts.Value{Object: obj}
}

// deadlineSSHServerClient records the context deadline of each call while
// replaying canned outputs.
type deadlineSSHServerClient struct {
	fakeSSHServerClient
	deadlines map[string]time.Time
	has       map[string]bool
}

func (f *deadlineSSHServerClient) Create(ctx context.Context, in winclient.SSHServerInput) (*winclient.SSHServerState, error) {
	f.deadlines["create"], f.has["create"] = ctx.Deadline()
	return f.fakeSSHServerClient.Create(ctx, in)
}

func (f *deadlineSSHServerClient) Read(ctx context.Context) (*winclient.SSHServerState, error) {
	f.deadlines["read"], f.has["read"] = ctx.Deadline()
	return f.fakeSSHServerClient.Read(ctx)
}

func (f *deadlineSSHServerClient) Update(ctx context.Context, in winclient.SSHServerInput) (*winclient.SSHServerState, error) {
	f.deadlines["update"], f.has["update"] = ctx.Deadline()
	return f.fakeSSHServerClient.Update(ctx, in)
}

func (f *deadlineSSHServerClient) Delete(ctx context.Context) error {
	f.deadlines["delete"], f.has["delete"] = ctx.Deadline()
	return f.fakeSSHServerClient.Delete(ctx)
}

func TestWindowsSSHServerResource_TimeoutsDefaultAndCustom(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		op     string
		custom string // empty = absent timeouts block (default 10m)
		want   time.Duration
	}{
		{"create default", "create", "", sshServerDefaultTimeout},
		{"create custom", "create", "5s", 5 * time.Second},
		{"read default", "read", "", sshServerDefaultTimeout},
		{"read custom", "read", "5s", 5 * time.Second},
		{"update default", "update", "", sshServerDefaultTimeout},
		{"update custom", "update", "5s", 5 * time.Second},
		{"delete default", "delete", "", sshServerDefaultTimeout},
		{"delete custom", "delete", "5s", 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := okSSHServerState()
			base := &fakeSSHServerClient{createOut: live, readOut: live, updateOut: live}
			fc := &deadlineSSHServerClient{
				fakeSSHServerClient: *base,
				deadlines:           map[string]time.Time{},
				has:                 map[string]bool{},
			}
			r := &windowsSSHServerResource{ssh: fc}

			var timeoutsAttr tftypes.Value
			if tc.custom == "" {
				timeoutsAttr = sshServerNullTimeoutsValue()
			} else {
				tv := sshServerTimeoutsValue(t, map[string]string{tc.op: tc.custom})
				raw, err := tv.ToTerraformValue(ctx)
				if err != nil {
					t.Fatalf("ToTerraformValue: %v", err)
				}
				timeoutsAttr = raw
			}

			switch tc.op {
			case "create":
				req := resource.CreateRequest{Plan: sshServerPlan(t, map[string]tftypes.Value{"timeouts": timeoutsAttr})}
				resp := &resource.CreateResponse{State: sshServerState(t, nil)}
				r.Create(ctx, req, resp)
				if resp.Diagnostics.HasError() {
					t.Fatalf("Create diags: %v", fpDiagSummaries(resp.Diagnostics))
				}
			case "read":
				st := sshServerState(t, map[string]tftypes.Value{"timeouts": timeoutsAttr})
				req := resource.ReadRequest{State: st}
				resp := &resource.ReadResponse{State: st}
				r.Read(ctx, req, resp)
				if resp.Diagnostics.HasError() {
					t.Fatalf("Read diags: %v", fpDiagSummaries(resp.Diagnostics))
				}
			case "update":
				req := resource.UpdateRequest{
					Plan:  sshServerPlan(t, map[string]tftypes.Value{"timeouts": timeoutsAttr}),
					State: sshServerState(t, nil),
				}
				resp := &resource.UpdateResponse{State: sshServerState(t, nil)}
				r.Update(ctx, req, resp)
				if resp.Diagnostics.HasError() {
					t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
				}
			case "delete":
				st := sshServerState(t, map[string]tftypes.Value{"timeouts": timeoutsAttr})
				req := resource.DeleteRequest{State: st}
				resp := &resource.DeleteResponse{State: st}
				r.Delete(ctx, req, resp)
				if resp.Diagnostics.HasError() {
					t.Fatalf("Delete diags: %v", fpDiagSummaries(resp.Diagnostics))
				}
			}
			if !fc.has[tc.op] {
				t.Fatalf("%s ran without a context deadline; timeouts.%s is not bound", tc.op, tc.op)
			}
			if remaining := time.Until(fc.deadlines[tc.op]); remaining <= 0 || remaining > tc.want {
				t.Errorf("%s deadline in %v, want (0, %v]", tc.op, remaining, tc.want)
			}
		})
	}
}
