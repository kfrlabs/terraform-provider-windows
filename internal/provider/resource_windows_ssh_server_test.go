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
//	                        config_hash computed-only (config_hash carries
//	                        NO UseStateForUnknown — F12), id singleton
//	Input mapping         — null/unknown plan values stay unmanaged (nil);
//	                        MapValEmpty -> non-nil empty map (F16)
//	Model mapping         — empty observed + null hint projects to null,
//	                        empty observed + explicit-empty hint projects to
//	                        MapValEmpty (F16), nil prints to empty list, id
//	                        anchored to "sshd"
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
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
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
		// Enhanced surface (issue #520): null by default in every
		// helper-built plan/state; dedicated cases override as needed.
		"kex_algorithms":                tftypes.List{ElementType: tftypes.String},
		"ciphers":                       tftypes.List{ElementType: tftypes.String},
		"macs":                          tftypes.List{ElementType: tftypes.String},
		"host_key_algorithms":           tftypes.List{ElementType: tftypes.String},
		"authentication_methods":        tftypes.List{ElementType: tftypes.String},
		"listen_addresses":              tftypes.List{ElementType: tftypes.String},
		"address_family":                tftypes.String,
		"protocol":                      tftypes.String,
		"log_level":                     tftypes.String,
		"syslog_facility":               tftypes.String,
		"max_auth_tries":                tftypes.Number,
		"max_sessions":                  tftypes.Number,
		"max_startups":                  tftypes.String,
		"login_grace_time":              tftypes.Number,
		"client_alive_interval":         tftypes.Number,
		"client_alive_count_max":        tftypes.Number,
		"subsystems":                    tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"name": tftypes.String, "command": tftypes.String}}},
		"extra_config_lines":            tftypes.List{ElementType: tftypes.String},
		"match_blocks":                  tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"criteria": tftypes.String, "directives": tftypes.Map{ElementType: tftypes.String}}}},
		"host_keys":                     tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"type": tftypes.String, "bits": tftypes.Number, "path": tftypes.String, "fingerprint": tftypes.String, "public_key": tftypes.String}}},
		"host_key_regenerate_on_change": tftypes.String,
		"authorized_keys_paths":         tftypes.Map{ElementType: tftypes.String},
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
	obj := sshServerObjType()
	nullOf := func(name string) tftypes.Value {
		return tftypes.NewValue(obj.AttributeTypes[name], nil)
	}
	return map[string]tftypes.Value{
		"id":                            tftypes.NewValue(tftypes.String, nil),
		"port":                          tftypes.NewValue(tftypes.Number, nil),
		"password_authentication":       tftypes.NewValue(tftypes.Bool, nil),
		"pubkey_authentication":         tftypes.NewValue(tftypes.Bool, nil),
		"permit_empty_passwords":        tftypes.NewValue(tftypes.Bool, nil),
		"strict_modes":                  tftypes.NewValue(tftypes.Bool, nil),
		"service_startup":               tftypes.NewValue(tftypes.String, nil),
		"service_state":                 tftypes.NewValue(tftypes.String, nil),
		"firewall_enabled":              tftypes.NewValue(tftypes.Bool, nil),
		"authorized_keys":               tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, nil),
		"host_key_fingerprints":         tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
		"config_hash":                   tftypes.NewValue(tftypes.String, nil),
		"kex_algorithms":                nullOf("kex_algorithms"),
		"ciphers":                       nullOf("ciphers"),
		"macs":                          nullOf("macs"),
		"host_key_algorithms":           nullOf("host_key_algorithms"),
		"authentication_methods":        nullOf("authentication_methods"),
		"listen_addresses":              nullOf("listen_addresses"),
		"address_family":                nullOf("address_family"),
		"protocol":                      nullOf("protocol"),
		"log_level":                     nullOf("log_level"),
		"syslog_facility":               nullOf("syslog_facility"),
		"max_auth_tries":                nullOf("max_auth_tries"),
		"max_sessions":                  nullOf("max_sessions"),
		"max_startups":                  nullOf("max_startups"),
		"login_grace_time":              nullOf("login_grace_time"),
		"client_alive_interval":         nullOf("client_alive_interval"),
		"client_alive_count_max":        nullOf("client_alive_count_max"),
		"subsystems":                    nullOf("subsystems"),
		"extra_config_lines":            nullOf("extra_config_lines"),
		"match_blocks":                  nullOf("match_blocks"),
		"host_keys":                     nullOf("host_keys"),
		"host_key_regenerate_on_change": nullOf("host_key_regenerate_on_change"),
		"authorized_keys_paths":         nullOf("authorized_keys_paths"),
		"timeouts":                      sshServerNullTimeoutsValue(),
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
	if len(hashAttr.PlanModifiers) != 0 {
		t.Errorf("config_hash must carry no plan modifiers (F12: UseStateForUnknown reuses the prior-state hash and makes config-changing updates fail inconsistent), got %v", hashAttr.PlanModifiers)
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema missing timeouts block")
	}
}

// TestWindowsSSHServerResource_ConfigHashStaysUnknownOnHashInputUpdate is
// the F12 regression pin. config_hash is a hash of the managed directives
// (port, password/pubkey authentication, permit_empty_passwords,
// strict_modes), so ANY update to those inputs changes it. With
// UseStateForUnknown the framework planned the PRIOR-state hash as a known
// value on update, and Terraform core rejected the fresh hash returned by
// apply as inconsistent ("was <prior> but now <fresh>"). The planned value
// must therefore stay unknown on update, exactly like the other
// computed-only siblings (host_key_fingerprints etc.), so apply can
// return the fresh hash. The constant singleton id is the deliberate
// contrast: it keeps UseStateForUnknown, and applying its modifier chain
// to an unknown planned value with a known state must yield the state
// value — proving this harness would catch a reintroduced modifier.
func TestWindowsSSHServerResource_ConfigHashStaysUnknownOnHashInputUpdate(t *testing.T) {
	ctx := context.Background()
	s := sshServerTestSchema(ctx)

	hashAttr, ok := s.Attributes["config_hash"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["config_hash"])
	}
	if len(hashAttr.PlanModifiers) != 0 {
		t.Fatalf("config_hash must carry no plan modifiers, got %v", hashAttr.PlanModifiers)
	}

	// UseStateForUnknown no-ops when req.State.Raw is null (create), so the
	// simulated requests below carry a real prior-state Raw and a null
	// (known, unconfigured) ConfigValue for the computed-only attribute.
	applyModifiers := func(t *testing.T, attr string, mods []planmodifier.String, planned, stateVal types.String, priorState tfsdk.State) types.String {
		t.Helper()
		for _, mod := range mods {
			resp := &planmodifier.StringResponse{PlanValue: planned}
			mod.PlanModifyString(ctx, planmodifier.StringRequest{
				Path:        path.Root(attr),
				State:       priorState,
				ConfigValue: types.StringNull(),
				PlanValue:   planned,
				StateValue:  stateVal,
			}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("%s modifier diagnostics: %v", attr, resp.Diagnostics)
			}
			planned = resp.PlanValue
		}
		return planned
	}

	// Prior hash for the StrictModes=no directive set (F12 live values).
	const priorHash = "d95914364ebfa010989da2064f7dc3c68b277b11cd9896decfc76095108b2ac7"
	priorState := sshServerState(t, map[string]tftypes.Value{
		"id":           tftypes.NewValue(tftypes.String, winclient.SSHServerSingletonID),
		"strict_modes": tftypes.NewValue(tftypes.Bool, false),
		"config_hash":  tftypes.NewValue(tftypes.String, priorHash),
	})
	planned := applyModifiers(t, "config_hash", hashAttr.PlanModifiers,
		types.StringUnknown(), types.StringValue(priorHash), priorState)
	if !planned.IsUnknown() {
		t.Errorf("planned config_hash on a hash-input update = %v, want unknown (prior-state hash %q must not be reused as the planned value)", planned, priorHash)
	}

	// Contrast/control: the singleton id keeps UseStateForUnknown, and
	// driving its chain the same way turns unknown into the state value.
	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["id"])
	}
	if len(idAttr.PlanModifiers) != 1 || !reflect.DeepEqual(idAttr.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Fatalf("id must keep exactly UseStateForUnknown (constant singleton), got %v", idAttr.PlanModifiers)
	}
	plannedID := applyModifiers(t, "id", idAttr.PlanModifiers,
		types.StringUnknown(), types.StringValue(winclient.SSHServerSingletonID), priorState)
	if plannedID.IsUnknown() || plannedID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id modifier chain control: planned id = %v, want known %q from state", plannedID, winclient.SSHServerSingletonID)
	}
}

// TestWindowsSSHServerResource_UpdateStrictModesFlipReturnsFreshConfigHash
// pins the apply side of F12: an update flipping a hash input
// (strict_modes false -> true) whose planned config_hash is unknown must
// record the FRESH hash returned by the client (StrictModes=yes set in
// the F12 live reproduction), never the prior state hash.
func TestWindowsSSHServerResource_UpdateStrictModesFlipReturnsFreshConfigHash(t *testing.T) {
	const priorHash = "d95914364ebfa010989da2064f7dc3c68b277b11cd9896decfc76095108b2ac7" // StrictModes=no
	const freshHash = "1f2de3698e74ed9a1a7665b038a58cdb839e659ac1ea7a7544bca5a2026958c6" // StrictModes=yes

	live := okSSHServerState()
	live.StrictModes = true
	live.ConfigHash = freshHash
	fc := &fakeSSHServerClient{updateOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.UpdateRequest{
		Plan: sshServerPlan(t, map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, winclient.SSHServerSingletonID),
			"strict_modes": tftypes.NewValue(tftypes.Bool, true),
			"config_hash":  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		}),
		State: sshServerState(t, map[string]tftypes.Value{
			"id":           tftypes.NewValue(tftypes.String, winclient.SSHServerSingletonID),
			"strict_modes": tftypes.NewValue(tftypes.Bool, false),
			"config_hash":  tftypes.NewValue(tftypes.String, priorHash),
		}),
	}
	resp := &resource.UpdateResponse{State: sshServerState(t, nil)}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.updateIn.StrictModes == nil || !*fc.updateIn.StrictModes {
		t.Errorf("Update strict_modes = %+v, want true (the flipped hash input)", fc.updateIn.StrictModes)
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.ConfigHash.ValueString() != freshHash {
		t.Errorf("config_hash after flip update = %q, want fresh %q (prior %q must not be carried into state)", m.ConfigHash.ValueString(), freshHash, priorHash)
	}
	if !m.StrictModes.ValueBool() {
		t.Error("strict_modes must refresh to true after the flip")
	}
	if m.ID.ValueString() != winclient.SSHServerSingletonID {
		t.Errorf("id must stay the singleton, got %q", m.ID.ValueString())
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

// TestSSHServerModelFromState_EmptyKeysAndNilPrints pins the null-hint half
// of the F16 contract: with no explicit-empty intent (null hint), an empty
// observed result still projects to null, and nil fingerprints to an empty
// list. The explicit-empty half is pinned by
// TestSSHServerModelFromState_EmptyMapHint.
func TestSSHServerModelFromState_EmptyKeysAndNilPrints(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics
	st := okSSHServerState()
	st.AuthorizedKeys = map[string]string{}
	st.HostKeyFingerprints = nil
	m := sshServerModelFromState(ctx, st, types.MapNull(types.StringType), &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if !m.AuthorizedKeys.IsNull() {
		t.Error("empty authorized_keys with a null hint must project to null")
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

// TestSSHServerModelFromState_EmptyMapHint is the F16 projection table: the
// host cannot distinguish "explicitly emptied" from "never managed", so an
// empty observed result projects to MapValEmpty only when the hint (plan on
// Create/Update, prior state on Read) is a known empty map. Non-empty
// observed keys always win over any hint.
func TestSSHServerModelFromState_EmptyMapHint(t *testing.T) {
	ctx := context.Background()
	emptyHint, dh := types.MapValueFrom(ctx, types.StringType, map[string]string{})
	if dh.HasError() {
		t.Fatalf("empty hint: %v", dh)
	}
	nonEmptyHint, d := types.MapValueFrom(ctx, types.StringType, map[string]string{"alice": "ssh-ed25519 AAAA alice"})
	if d.HasError() {
		t.Fatalf("non-empty hint: %v", d)
	}
	observed := map[string]string{"alice": "ssh-ed25519 AAAA alice"}

	for _, tc := range []struct {
		name     string
		observed map[string]string
		hint     types.Map
		wantNull bool
		wantKeys map[string]string
	}{
		{"empty observed + empty hint -> empty map", map[string]string{}, emptyHint, false, map[string]string{}},
		{"empty observed + null hint -> null", map[string]string{}, types.MapNull(types.StringType), true, nil},
		{"empty observed + unknown hint -> null", map[string]string{}, types.MapUnknown(types.StringType), true, nil},
		{"empty observed + non-empty hint -> null (out-of-band removal)", map[string]string{}, nonEmptyHint, true, nil},
		{"nil observed + empty hint -> empty map", nil, emptyHint, false, map[string]string{}},
		{"observed + empty hint -> observed wins", observed, emptyHint, false, observed},
		{"observed + null hint -> observed wins", observed, types.MapNull(types.StringType), false, observed},
		{"observed + unknown hint -> observed wins", observed, types.MapUnknown(types.StringType), false, observed},
		{"observed + non-empty hint -> observed wins", observed, nonEmptyHint, false, observed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diags diag.Diagnostics
			st := okSSHServerState()
			st.AuthorizedKeys = tc.observed
			m := sshServerModelFromState(ctx, st, tc.hint, &diags)
			if diags.HasError() {
				t.Fatalf("diags: %v", diags)
			}
			if tc.wantNull {
				if !m.AuthorizedKeys.IsNull() {
					t.Errorf("authorized_keys = %v, want null", m.AuthorizedKeys)
				}
				return
			}
			if m.AuthorizedKeys.IsNull() || m.AuthorizedKeys.IsUnknown() {
				t.Fatalf("authorized_keys = %v, want a known map", m.AuthorizedKeys)
			}
			got := map[string]string{}
			diags.Append(m.AuthorizedKeys.ElementsAs(ctx, &got, false)...)
			if diags.HasError() {
				t.Fatalf("ElementsAs: %v", diags)
			}
			if !reflect.DeepEqual(got, tc.wantKeys) {
				t.Errorf("authorized_keys = %+v, want %+v", got, tc.wantKeys)
			}
		})
	}
}

// TestSSHServerInputFromPlan_EmptyVsNullKeys pins the input half of F16:
// MapValEmpty must reach the client as a non-nil empty map (authoritative
// removal), distinct from MapNull (untouched, nil).
func TestSSHServerInputFromPlan_EmptyVsNullKeys(t *testing.T) {
	ctx := context.Background()
	base := windowsSSHServerModel{
		Port:                 types.Int64Value(2222),
		PasswordAuth:         types.BoolValue(true),
		PubkeyAuth:           types.BoolValue(true),
		PermitEmptyPasswords: types.BoolValue(false),
		StrictModes:          types.BoolValue(true),
		ServiceStartup:       types.StringValue("Manual"),
		ServiceState:         types.StringValue("stopped"),
		FirewallEnabled:      types.BoolValue(true),
	}

	plan := base
	emptyMap, dem := types.MapValueFrom(ctx, types.StringType, map[string]string{})
	if dem.HasError() {
		t.Fatalf("empty map: %v", dem)
	}
	plan.AuthorizedKeys = emptyMap
	var diags diag.Diagnostics
	in := sshServerInputFromPlan(ctx, plan, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.AuthorizedKeys == nil || len(in.AuthorizedKeys) != 0 {
		t.Errorf("MapValEmpty must map to a non-nil empty input map, got %+v", in.AuthorizedKeys)
	}

	plan = base
	plan.AuthorizedKeys = types.MapNull(types.StringType)
	diags = diag.Diagnostics{}
	in = sshServerInputFromPlan(ctx, plan, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.AuthorizedKeys != nil {
		t.Errorf("MapNull must map to a nil input map (untouched), got %+v", in.AuthorizedKeys)
	}

	plan = base
	plan.AuthorizedKeys = types.MapUnknown(types.StringType)
	diags = diag.Diagnostics{}
	in = sshServerInputFromPlan(ctx, plan, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.AuthorizedKeys != nil {
		t.Errorf("unknown map must map to a nil input map (untouched), got %+v", in.AuthorizedKeys)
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
// F16 — authoritative empty map (managed -> {}) must project to MapValEmpty
// ---------------------------------------------------------------------------

// TestWindowsSSHServerResource_UpdateEmptyMapProjectsEmpty is the exact F16
// unit assertion: plan authorized_keys=MapValEmpty with the client returning
// an empty observed map must yield a non-null empty state map (previously
// null -> "inconsistent result after apply"). The dropped-user injection
// (prior alice -> explicit "") must still reach the client.
func TestWindowsSSHServerResource_UpdateEmptyMapProjectsEmpty(t *testing.T) {
	live := okSSHServerState()
	live.AuthorizedKeys = map[string]string{}
	fc := &fakeSSHServerClient{updateOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.UpdateRequest{
		Plan: sshServerPlan(t, map[string]tftypes.Value{
			"authorized_keys": sshServerKeysValue(t, map[string]string{}),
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
	if fc.updateIn.AuthorizedKeys == nil {
		t.Fatal("empty plan map must reach the client as a non-nil map")
	}
	if v, ok := fc.updateIn.AuthorizedKeys["alice"]; !ok || v != "" {
		t.Errorf("dropped user must be sent as an explicit empty entry, got %+v", fc.updateIn.AuthorizedKeys)
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.AuthorizedKeys.IsNull() || m.AuthorizedKeys.IsUnknown() || len(m.AuthorizedKeys.Elements()) != 0 {
		t.Errorf("authorized_keys must project to a known empty map (MapValEmpty), got %v", m.AuthorizedKeys)
	}
}

func TestWindowsSSHServerResource_CreateEmptyMapProjectsEmpty(t *testing.T) {
	live := okSSHServerState()
	live.AuthorizedKeys = map[string]string{}
	fc := &fakeSSHServerClient{createOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	req := resource.CreateRequest{Plan: sshServerPlan(t, map[string]tftypes.Value{
		"authorized_keys": sshServerKeysValue(t, map[string]string{}),
	})}
	resp := &resource.CreateResponse{State: sshServerState(t, nil)}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.createIn.AuthorizedKeys == nil || len(fc.createIn.AuthorizedKeys) != 0 {
		t.Errorf("empty plan map must reach the client as a non-nil empty map, got %+v", fc.createIn.AuthorizedKeys)
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.AuthorizedKeys.IsNull() || m.AuthorizedKeys.IsUnknown() || len(m.AuthorizedKeys.Elements()) != 0 {
		t.Errorf("authorized_keys must project to a known empty map (MapValEmpty), got %v", m.AuthorizedKeys)
	}
}

// TestWindowsSSHServerResource_ReadPreservesEmptyMap pins the Read half of
// F16: a prior-state MapValEmpty must survive refresh (observed empty + prior
// empty hint -> MapValEmpty), so the plan after a successful empty apply is
// empty instead of a perpetual diff.
func TestWindowsSSHServerResource_ReadPreservesEmptyMap(t *testing.T) {
	live := okSSHServerState()
	live.AuthorizedKeys = map[string]string{}
	fc := &fakeSSHServerClient{readOut: live}
	r := &windowsSSHServerResource{ssh: fc}

	prior := sshServerState(t, map[string]tftypes.Value{
		"authorized_keys": sshServerKeysValue(t, map[string]string{}),
	})
	req := resource.ReadRequest{State: prior}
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
	if m.AuthorizedKeys.IsNull() || m.AuthorizedKeys.IsUnknown() || len(m.AuthorizedKeys.Elements()) != 0 {
		t.Errorf("prior empty map must be preserved across Read (MapValEmpty), got %v", m.AuthorizedKeys)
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

// ---------------------------------------------------------------------------
// Enhanced surface (issue #520 gaps 1-5) — Phase 4 coverage
// ---------------------------------------------------------------------------

// sshServerEnhancedObservedState returns a fully-populated enhanced
// observed state for projection/hint tests.
func sshServerEnhancedObservedState() *winclient.SSHServerState {
	st := okSSHServerState()
	st.KexAlgorithms = []string{"curve25519-sha256"}
	st.Ciphers = []string{}
	st.HostKeyAlgorithms = []string{"ssh-ed25519"}
	st.AuthenticationMethods = []string{"publickey"}
	st.ListenAddresses = []string{"10.0.0.5"}
	st.AddressFamily = "inet"
	st.Protocol = "2"
	st.LogLevel = "VERBOSE"
	st.SyslogFacility = "LOCAL3"
	st.MaxAuthTries = 3
	st.MaxSessions = 5
	st.MaxStartups = "5:30:60"
	st.LoginGraceTime = 30
	st.ClientAliveInterval = 15
	st.ClientAliveCountMax = 2
	st.Subsystems = []winclient.SSHServerSubsystem{{Name: "sftp", Command: "sftp-server.exe"}}
	st.ExtraConfigLines = []string{"AcceptEnv LANG"}
	st.MatchBlocks = []winclient.SSHServerMatchBlock{
		{Criteria: "Group administrators", Directives: map[string]string{"log_level": "VERBOSE"}},
	}
	st.AllMatchBlocks = []winclient.SSHServerMatchBlock{
		{Criteria: "Group administrators", Directives: map[string]string{"log_level": "VERBOSE"}},
		{Criteria: "User bob", Directives: map[string]string{"max_sessions": "2"}},
	}
	st.HostKeys = []winclient.SSHServerHostKey{
		{Type: "rsa", Bits: 3072, Path: `C:\ProgramData\ssh\ssh_host_rsa_key`, Fingerprint: "SHA256:rsa", PublicKey: "ssh-rsa AAAArsa"},
		{Type: "ed25519", Bits: 256, Path: `C:\ProgramData\ssh\ssh_host_ed25519_key`, Fingerprint: "SHA256:ed", PublicKey: "ssh-ed25519 AAAAed"},
	}
	// Directive-backed keys: HostKeyPaths mirrors the rendered
	// HostKey lines so the resource projection adopts these keys
	// (default-file discoveries with no HostKey lines stay null).
	st.HostKeyPaths = []string{`C:\ProgramData\ssh\ssh_host_rsa_key`, `C:\ProgramData\ssh\ssh_host_ed25519_key`}
	st.AuthorizedKeysPaths = map[string]string{"alice": `C:\ProgramData\ssh\administrators_authorized_keys`}
	return st
}

// sshServerStringListValTF builds a known (possibly empty) types.List of
// strings for plan/state overrides via ToTerraformValue.
func sshServerStringListValTF(t *testing.T, vals []string) tftypes.Value {
	t.Helper()
	v, d := types.ListValueFrom(context.Background(), types.StringType, vals)
	if d.HasError() {
		t.Fatalf("ListValueFrom: %v", d)
	}
	raw, err := v.ToTerraformValue(context.Background())
	if err != nil {
		t.Fatalf("ToTerraformValue: %v", err)
	}
	return raw
}

func sshServerSubsystemsListVal(t *testing.T, subs []winclient.SSHServerSubsystem) types.List {
	t.Helper()
	elem := types.ObjectType{AttrTypes: sshServerSubsystemAttrTypes()}
	vals := make([]attr.Value, 0, len(subs))
	for _, s := range subs {
		obj, d := types.ObjectValue(sshServerSubsystemAttrTypes(), map[string]attr.Value{
			"name":    types.StringValue(s.Name),
			"command": types.StringValue(s.Command),
		})
		if d.HasError() {
			t.Fatalf("ObjectValue subsystem: %v", d)
		}
		vals = append(vals, obj)
	}
	v, d := types.ListValue(elem, vals)
	if d.HasError() {
		t.Fatalf("ListValue subsystems: %v", d)
	}
	return v
}

func sshServerMatchBlocksListVal(t *testing.T, blocks []winclient.SSHServerMatchBlock) types.List {
	t.Helper()
	elem := types.ObjectType{AttrTypes: sshServerMatchBlockAttrTypes()}
	vals := make([]attr.Value, 0, len(blocks))
	for _, b := range blocks {
		dir := b.Directives
		if dir == nil {
			dir = map[string]string{}
		}
		dirVal, d := types.MapValueFrom(context.Background(), types.StringType, dir)
		if d.HasError() {
			t.Fatalf("MapValueFrom match directives: %v", d)
		}
		obj, d := types.ObjectValue(sshServerMatchBlockAttrTypes(), map[string]attr.Value{
			"criteria":   types.StringValue(b.Criteria),
			"directives": dirVal,
		})
		if d.HasError() {
			t.Fatalf("ObjectValue match block: %v", d)
		}
		vals = append(vals, obj)
	}
	v, d := types.ListValue(elem, vals)
	if d.HasError() {
		t.Fatalf("ListValue match blocks: %v", d)
	}
	return v
}

func sshServerHostKeyModelListVal(t *testing.T, keys []windowsSSHServerHostKeyModel) types.List {
	t.Helper()
	elem := types.ObjectType{AttrTypes: sshServerHostKeyAttrTypes()}
	vals := make([]attr.Value, 0, len(keys))
	for _, k := range keys {
		obj, d := types.ObjectValue(sshServerHostKeyAttrTypes(), map[string]attr.Value{
			"type":        k.Type,
			"bits":        k.Bits,
			"path":        k.Path,
			"fingerprint": k.Fingerprint,
			"public_key":  k.PublicKey,
		})
		if d.HasError() {
			t.Fatalf("ObjectValue host key: %v", d)
		}
		vals = append(vals, obj)
	}
	v, d := types.ListValue(elem, vals)
	if d.HasError() {
		t.Fatalf("ListValue host keys: %v", d)
	}
	return v
}

// TestWindowsSSHServerResource_SchemaEnhancedSurface pins the enhanced
// schema shape: every new attribute present with the specced
// Optional/Computed, nested shapes, validators present, computed-only
// authorized_keys_paths, delegation + lockout documentation, and the
// F12 invariants (config_hash no plan modifiers, id UseStateForUnknown).
func TestWindowsSSHServerResource_SchemaEnhancedSurface(t *testing.T) {
	s := sshServerTestSchema(context.Background())

	optionalComputed := []string{
		"kex_algorithms", "ciphers", "macs", "host_key_algorithms",
		"authentication_methods", "listen_addresses", "address_family",
		"protocol", "log_level", "syslog_facility", "max_auth_tries",
		"max_sessions", "max_startups", "login_grace_time",
		"client_alive_interval", "client_alive_count_max", "subsystems",
		"extra_config_lines", "match_blocks", "host_keys",
		"host_key_regenerate_on_change",
	}
	for _, name := range optionalComputed {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing enhanced attribute %q", name)
		}
	}
	pathsAttr, ok := s.Attributes["authorized_keys_paths"].(schema.MapAttribute)
	if !ok {
		t.Fatalf("authorized_keys_paths: got %T, want MapAttribute", s.Attributes["authorized_keys_paths"])
	}
	if !pathsAttr.Computed || pathsAttr.Optional || pathsAttr.Required {
		t.Error("authorized_keys_paths must be computed only")
	}

	// String-scalar validators.
	for _, name := range []string{"address_family", "protocol", "log_level", "syslog_facility", "max_startups", "host_key_regenerate_on_change"} {
		a, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s: got %T, want StringAttribute", name, s.Attributes[name])
		}
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed", name)
		}
		if len(a.Validators) == 0 {
			t.Errorf("%s must carry validators", name)
		}
	}
	// Int-scalar validators.
	for _, name := range []string{"max_auth_tries", "max_sessions", "login_grace_time", "client_alive_interval", "client_alive_count_max"} {
		a, ok := s.Attributes[name].(schema.Int64Attribute)
		if !ok {
			t.Fatalf("%s: got %T, want Int64Attribute", name, s.Attributes[name])
		}
		if !a.Optional || !a.Computed || len(a.Validators) == 0 {
			t.Errorf("%s must be Optional+Computed with a range validator", name)
		}
	}
	// String-list validators.
	for _, name := range []string{"kex_algorithms", "ciphers", "macs", "host_key_algorithms", "authentication_methods", "listen_addresses", "extra_config_lines"} {
		a, ok := s.Attributes[name].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s: got %T, want ListAttribute", name, s.Attributes[name])
		}
		if !a.Optional || !a.Computed || len(a.Validators) == 0 {
			t.Errorf("%s must be Optional+Computed with list validators", name)
		}
	}

	// Nested shapes.
	subs, ok := s.Attributes["subsystems"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("subsystems: got %T, want ListNestedAttribute", s.Attributes["subsystems"])
	}
	if na, ok := subs.NestedObject.Attributes["name"].(schema.StringAttribute); !ok || !na.Required {
		t.Error("subsystems.name must be Required")
	}
	if ca, ok := subs.NestedObject.Attributes["command"].(schema.StringAttribute); !ok || !ca.Required {
		t.Error("subsystems.command must be Required")
	}
	match, ok := s.Attributes["match_blocks"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("match_blocks: got %T, want ListNestedAttribute", s.Attributes["match_blocks"])
	}
	if ca, ok := match.NestedObject.Attributes["criteria"].(schema.StringAttribute); !ok || !ca.Required {
		t.Error("match_blocks.criteria must be Required")
	}
	if da, ok := match.NestedObject.Attributes["directives"].(schema.MapAttribute); !ok || !da.Required {
		t.Error("match_blocks.directives must be Required Map")
	}
	hk, ok := s.Attributes["host_keys"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("host_keys: got %T, want ListNestedAttribute", s.Attributes["host_keys"])
	}
	if ta, ok := hk.NestedObject.Attributes["type"].(schema.StringAttribute); !ok || !ta.Required || len(ta.Validators) == 0 {
		t.Error("host_keys.type must be Required with the rsa|ecdsa|ed25519 validator")
	}
	if ba, ok := hk.NestedObject.Attributes["bits"].(schema.Int64Attribute); !ok || !ba.Optional || !ba.Computed || len(ba.Validators) == 0 {
		t.Error("host_keys.bits must be Optional+Computed with the generic 1..16384 validator (per-type matrix is winclient-side)")
	}
	if pa, ok := hk.NestedObject.Attributes["path"].(schema.StringAttribute); !ok || !pa.Optional || !pa.Computed || len(pa.Validators) == 0 {
		t.Error("host_keys.path must be Optional+Computed with the absolute-path validator")
	}
	for _, n := range []string{"fingerprint", "public_key"} {
		if fa, ok := hk.NestedObject.Attributes[n].(schema.StringAttribute); !ok || !fa.Computed || fa.Optional || fa.Required {
			t.Errorf("host_keys.%s must be computed only", n)
		}
	}

	// Documentation: delegation (gap 1) + lockout hazards (gap 4).
	for _, frag := range []string{"OpenSSH.Server~~~~0.0.1.0", "windows_capability", "never installs"} {
		if !strings.Contains(s.MarkdownDescription, frag) {
			t.Errorf("schema markdown must document delegation (%q missing)", frag)
		}
	}
	for _, name := range []string{"kex_algorithms", "authentication_methods", "listen_addresses"} {
		a, ok := s.Attributes[name].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s: got %T, want ListAttribute", name, s.Attributes[name])
		}
		if !strings.Contains(a.MarkdownDescription, "LOCKOUT HAZARD") {
			t.Errorf("%s markdown must carry the LOCKOUT HAZARD warning", name)
		}
	}
	if a, ok := s.Attributes["host_key_regenerate_on_change"].(schema.StringAttribute); !ok || !strings.Contains(a.MarkdownDescription, "NOT") {
		t.Error("rotation token docs must state it is NOT written to sshd_config / NOT host-observed")
	}

	// F12 invariants preserved on the enhanced schema.
	hashAttr, ok := s.Attributes["config_hash"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("config_hash: got %T, want StringAttribute", s.Attributes["config_hash"])
	}
	if len(hashAttr.PlanModifiers) != 0 {
		t.Errorf("config_hash must keep no plan modifiers (F12), got %v", hashAttr.PlanModifiers)
	}
	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("id: got %T, want StringAttribute", s.Attributes["id"])
	}
	if len(idAttr.PlanModifiers) != 1 {
		t.Errorf("id must keep exactly UseStateForUnknown, got %v", idAttr.PlanModifiers)
	}
}

// TestWindowsSSHServerResource_EnhancedValidators drives the schema
// validators for the new surface (enums, ranges, regexes, list
// uniqueness, token printable/length, nested name/type/bits).
func TestWindowsSSHServerResource_EnhancedValidators(t *testing.T) {
	ctx := context.Background()
	s := sshServerTestSchema(ctx)

	runString := func(t *testing.T, attr string, attrs map[string]schema.Attribute, val types.String) bool {
		t.Helper()
		a, ok := attrs[attr].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s: got %T, want StringAttribute", attr, attrs[attr])
		}
		resp := &validator.StringResponse{}
		for _, v := range a.Validators {
			v.ValidateString(ctx, validator.StringRequest{Path: path.Root(attr), ConfigValue: val}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		return resp.Diagnostics.HasError()
	}
	runInt := func(t *testing.T, attr string, attrs map[string]schema.Attribute, val types.Int64) bool {
		t.Helper()
		a, ok := attrs[attr].(schema.Int64Attribute)
		if !ok {
			t.Fatalf("%s: got %T, want Int64Attribute", attr, attrs[attr])
		}
		resp := &validator.Int64Response{}
		for _, v := range a.Validators {
			v.ValidateInt64(ctx, validator.Int64Request{Path: path.Root(attr), ConfigValue: val}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		return resp.Diagnostics.HasError()
	}
	runList := func(t *testing.T, attr string, val types.List) bool {
		t.Helper()
		a, ok := s.Attributes[attr].(schema.ListAttribute)
		if !ok {
			t.Fatalf("%s: got %T, want ListAttribute", attr, s.Attributes[attr])
		}
		resp := &validator.ListResponse{}
		for _, v := range a.Validators {
			v.ValidateList(ctx, validator.ListRequest{Path: path.Root(attr), ConfigValue: val}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		return resp.Diagnostics.HasError()
	}
	strList := func(t *testing.T, vals []string) types.List {
		t.Helper()
		v, d := types.ListValueFrom(ctx, types.StringType, vals)
		if d.HasError() {
			t.Fatalf("ListValueFrom: %v", d)
		}
		return v
	}

	for _, tc := range []struct {
		attr    string
		val     string
		wantErr bool
	}{
		{"address_family", "any", false}, {"address_family", "inet6", false},
		{"address_family", "ANY", true}, {"address_family", "inet4", true},
		{"protocol", "2", false}, {"protocol", "1", true}, {"protocol", "", true},
		{"log_level", "INFO", false}, {"log_level", "DEBUG3", false},
		{"log_level", "info", true}, {"log_level", "TRACE", true},
		{"syslog_facility", "AUTH", false}, {"syslog_facility", "LOCAL7", false},
		{"syslog_facility", "LOCAL8", true}, {"syslog_facility", "auth", true},
		{"max_startups", "10", false}, {"max_startups", "10:30", false}, {"max_startups", "10:30:100", false},
		{"max_startups", "10:30:100:5", true}, {"max_startups", "10:", true}, {"max_startups", "a:b", true},
		{"host_key_regenerate_on_change", "v1-rotate", false},
		{"host_key_regenerate_on_change", "", true},
		{"host_key_regenerate_on_change", strings.Repeat("v", 129), true},
		{"host_key_regenerate_on_change", "a\tb", true},
	} {
		if got := runString(t, tc.attr, s.Attributes, types.StringValue(tc.val)); got != tc.wantErr {
			t.Errorf("%s=%q: wantErr=%v, got %v", tc.attr, tc.val, tc.wantErr, got)
		}
	}
	// Null/unknown string config values never error.
	if runString(t, "log_level", s.Attributes, types.StringNull()) || runString(t, "log_level", s.Attributes, types.StringUnknown()) {
		t.Error("null/unknown log_level must not error")
	}

	for _, tc := range []struct {
		attr    string
		val     int64
		wantErr bool
	}{
		{"max_auth_tries", 1, false}, {"max_auth_tries", 1000, false}, {"max_auth_tries", 0, true}, {"max_auth_tries", 1001, true},
		{"max_sessions", 10, false}, {"max_sessions", 0, true},
		{"login_grace_time", 0, false}, {"login_grace_time", 86400, false}, {"login_grace_time", -1, true}, {"login_grace_time", 86401, true},
		{"client_alive_interval", 0, false}, {"client_alive_interval", 86401, true},
		{"client_alive_count_max", 1000, false}, {"client_alive_count_max", 1001, true}, {"client_alive_count_max", -1, true},
	} {
		if got := runInt(t, tc.attr, s.Attributes, types.Int64Value(tc.val)); got != tc.wantErr {
			t.Errorf("%s=%d: wantErr=%v, got %v", tc.attr, tc.val, tc.wantErr, got)
		}
	}

	for _, tc := range []struct {
		attr    string
		vals    []string
		wantErr bool
	}{
		{"kex_algorithms", []string{"curve25519-sha256"}, false},
		{"kex_algorithms", []string{"bad token"}, true},
		{"kex_algorithms", []string{strings.Repeat("a", 65)}, true},
		{"kex_algorithms", []string{"a1", "a1"}, true},
		{"ciphers", []string{"aes256-gcm@openssh.com"}, false},
		{"ciphers", []string{"bad!token"}, true},
		{"macs", []string{"hmac-sha2-256"}, false},
		{"macs", []string{"a", "a"}, true},
		{"host_key_algorithms", []string{"ssh-ed25519"}, false},
		{"host_key_algorithms", []string{"ssh ed25519"}, true},
		{"authentication_methods", []string{"publickey"}, false},
		{"authentication_methods", []string{"publickey,password"}, false},
		{"authentication_methods", []string{"Publickey"}, true},
		{"authentication_methods", []string{"publickey", "publickey"}, true},
		{"listen_addresses", []string{"10.0.0.1:2222"}, false},
		{"listen_addresses", []string{"[::1]:22"}, false},
		{"listen_addresses", []string{"bad host"}, true},
		{"listen_addresses", []string{"h", "h"}, true},
		{"extra_config_lines", []string{"AcceptEnv LANG"}, false},
		{"extra_config_lines", []string{""}, true},
	} {
		if got := runList(t, tc.attr, strList(t, tc.vals)); got != tc.wantErr {
			t.Errorf("%s=%q: wantErr=%v, got %v", tc.attr, tc.vals, tc.wantErr, got)
		}
	}
	if runList(t, "kex_algorithms", types.ListNull(types.StringType)) {
		t.Error("null kex list must not error")
	}
	if runList(t, "kex_algorithms", types.ListUnknown(types.StringType)) {
		t.Error("unknown kex list must not error")
	}

	// Nested-object validators.
	subsObj, ok := s.Attributes["subsystems"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("subsystems: got %T, want ListNestedAttribute", s.Attributes["subsystems"])
	}
	subsAttrs := subsObj.NestedObject.Attributes
	if runString(t, "name", subsAttrs, types.StringValue("-bad")) != true {
		t.Error("subsystems.name=-bad must error (regex)")
	}
	if runString(t, "name", subsAttrs, types.StringValue("sftp-server")) != false {
		t.Error("subsystems.name=sftp-server must pass")
	}
	if runString(t, "command", subsAttrs, types.StringValue("")) != true {
		t.Error("subsystems.command empty must error (LengthAtLeast 1)")
	}
	if runString(t, "command", subsAttrs, types.StringValue(" sftp-server.exe")) != true {
		t.Error("subsystems.command with leading whitespace must error")
	}
	if runString(t, "command", subsAttrs, types.StringValue("sftp-server.exe ")) != true {
		t.Error("subsystems.command with trailing whitespace must error")
	}
	if runString(t, "command", subsAttrs, types.StringValue("sftp-server.exe -l")) != false {
		t.Error("subsystems.command without edge whitespace must pass")
	}
	hkObj, ok := s.Attributes["host_keys"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("host_keys: got %T, want ListNestedAttribute", s.Attributes["host_keys"])
	}
	hkAttrs := hkObj.NestedObject.Attributes
	if runString(t, "type", hkAttrs, types.StringValue("dsa")) != true {
		t.Error("host_keys.type=dsa must error (OneOf)")
	}
	if runString(t, "type", hkAttrs, types.StringValue("ecdsa")) != false {
		t.Error("host_keys.type=ecdsa must pass")
	}
	if runString(t, "path", hkAttrs, types.StringValue("relative\\key")) != true {
		t.Error("host_keys.path relative must error (absolute-path regex)")
	}
	if runInt(t, "bits", hkAttrs, types.Int64Value(0)) != true {
		t.Error("host_keys.bits=0 must error (generic 1..16384)")
	}
	if runInt(t, "bits", hkAttrs, types.Int64Value(16384)) != false {
		t.Error("host_keys.bits=16384 must pass the generic range (per-type matrix is winclient-side)")
	}
	matchObj, ok := s.Attributes["match_blocks"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("match_blocks: got %T, want ListNestedAttribute", s.Attributes["match_blocks"])
	}
	matchAttrs := matchObj.NestedObject.Attributes
	if runString(t, "criteria", matchAttrs, types.StringValue("")) != true {
		t.Error("match_blocks.criteria empty must error (LengthAtLeast 1)")
	}
	if runString(t, "criteria", matchAttrs, types.StringValue(" User alice")) != true {
		t.Error("match_blocks.criteria with leading whitespace must error")
	}
	if runString(t, "criteria", matchAttrs, types.StringValue("User alice\t")) != true {
		t.Error("match_blocks.criteria with trailing whitespace must error")
	}
	if runString(t, "criteria", matchAttrs, types.StringValue("User alice")) != false {
		t.Error("match_blocks.criteria without edge whitespace must pass")
	}
	// Match directive values reject edge whitespace at schema level.
	dirAttr, ok := matchAttrs["directives"].(schema.MapAttribute)
	if !ok {
		t.Fatalf("directives: got %T, want MapAttribute", matchAttrs["directives"])
	}
	if len(dirAttr.Validators) == 0 {
		t.Fatal("directives values must carry a whitespace validator")
	}
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{
		{"VERBOSE", false}, {" VERBOSE", true}, {"VERBOSE ", true},
	} {
		mv, dv := types.MapValueFrom(ctx, types.StringType, map[string]string{"log_level": tc.val})
		if dv.HasError() {
			t.Fatalf("directive value map: %v", dv)
		}
		resp := &validator.MapResponse{}
		for _, v := range dirAttr.Validators {
			v.ValidateMap(ctx, validator.MapRequest{Path: path.Root("directives"), ConfigValue: mv}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("directives log_level=%q: wantErr=%v, got %v (%v)", tc.val, tc.wantErr, resp.Diagnostics.HasError(), resp.Diagnostics)
		}
	}
}

// TestSSHServerInputFromPlan_EnhancedNullUnknown pins untouched
// semantics: null/unknown enhanced plan values map to nil pointers /
// nil slices (host untouched) for every new field.
func TestSSHServerInputFromPlan_EnhancedNullUnknown(t *testing.T) {
	ctx := context.Background()
	m := windowsSSHServerModel{
		Port:                      types.Int64Value(2222),
		PasswordAuth:              types.BoolValue(true),
		PubkeyAuth:                types.BoolValue(true),
		PermitEmptyPasswords:      types.BoolValue(false),
		StrictModes:               types.BoolValue(true),
		KexAlgorithms:             types.ListNull(types.StringType),
		Ciphers:                   types.ListUnknown(types.StringType),
		MACs:                      types.ListNull(types.StringType),
		HostKeyAlgorithms:         types.ListUnknown(types.StringType),
		AuthenticationMethods:     types.ListNull(types.StringType),
		ListenAddresses:           types.ListUnknown(types.StringType),
		AddressFamily:             types.StringNull(),
		Protocol:                  types.StringUnknown(),
		LogLevel:                  types.StringNull(),
		SyslogFacility:            types.StringUnknown(),
		MaxAuthTries:              types.Int64Null(),
		MaxSessions:               types.Int64Unknown(),
		MaxStartups:               types.StringNull(),
		LoginGraceTime:            types.Int64Unknown(),
		ClientAliveInterval:       types.Int64Null(),
		ClientAliveCountMax:       types.Int64Unknown(),
		Subsystems:                types.ListNull(types.ObjectType{AttrTypes: sshServerSubsystemAttrTypes()}),
		ExtraConfigLines:          types.ListUnknown(types.StringType),
		MatchBlocks:               types.ListNull(types.ObjectType{AttrTypes: sshServerMatchBlockAttrTypes()}),
		HostKeys:                  types.ListUnknown(types.ObjectType{AttrTypes: sshServerHostKeyAttrTypes()}),
		HostKeyRegenerateOnChange: types.StringNull(),
		AuthorizedKeys:            types.MapNull(types.StringType),
	}
	var diags diag.Diagnostics
	in := sshServerInputFromPlan(ctx, m, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.KexAlgorithms != nil || in.Ciphers != nil || in.MACs != nil || in.HostKeyAlgorithms != nil ||
		in.AuthenticationMethods != nil || in.ListenAddresses != nil || in.ExtraConfigLines != nil {
		t.Errorf("null/unknown string lists must stay nil (untouched), got %+v", in)
	}
	if in.Subsystems != nil || in.MatchBlocks != nil || in.HostKeys != nil {
		t.Errorf("null/unknown nested lists must stay nil (untouched), got subs=%v match=%v keys=%v", in.Subsystems, in.MatchBlocks, in.HostKeys)
	}
	if in.AddressFamily != nil || in.Protocol != nil || in.LogLevel != nil || in.SyslogFacility != nil ||
		in.MaxAuthTries != nil || in.MaxSessions != nil || in.MaxStartups != nil ||
		in.LoginGraceTime != nil || in.ClientAliveInterval != nil || in.ClientAliveCountMax != nil {
		t.Errorf("null/unknown scalars must stay nil pointers (untouched), got %+v", in)
	}
	if in.HostKeyRegenerateOnChange != "" || in.RotateHostKeys {
		t.Errorf("null token must map to empty string + no rotation, got %q/%v", in.HostKeyRegenerateOnChange, in.RotateHostKeys)
	}
}

// TestSSHServerInputFromPlan_EnhancedValuesAndEmpty pins value
// forwarding (including default-equivalent scalars forwarded as
// non-nil pointers, the documented scalar-removal path) and the
// known-empty -> non-nil-empty authoritative mapping for every
// enhanced collection.
func TestSSHServerInputFromPlan_EnhancedValuesAndEmpty(t *testing.T) {
	ctx := context.Background()
	strList := func(vals []string) types.List {
		v, d := types.ListValueFrom(ctx, types.StringType, vals)
		if d.HasError() {
			t.Fatalf("ListValueFrom: %v", d)
		}
		return v
	}
	m := windowsSSHServerModel{
		AddressFamily:         types.StringValue("inet"),
		Protocol:              types.StringValue("2"),
		LogLevel:              types.StringValue("INFO"), // default-equivalent: removal path
		SyslogFacility:        types.StringValue("LOCAL3"),
		MaxAuthTries:          types.Int64Value(3),
		MaxSessions:           types.Int64Value(5),
		MaxStartups:           types.StringValue("5:30:60"),
		LoginGraceTime:        types.Int64Value(0), // explicit 0 must forward as non-nil
		ClientAliveInterval:   types.Int64Value(15),
		ClientAliveCountMax:   types.Int64Value(2),
		KexAlgorithms:         strList([]string{"curve25519-sha256"}),
		Ciphers:               strList([]string{"aes256-gcm@openssh.com"}),
		MACs:                  strList([]string{"hmac-sha2-256"}),
		HostKeyAlgorithms:     strList([]string{"ssh-ed25519"}),
		AuthenticationMethods: strList([]string{"publickey", "publickey,password"}),
		ListenAddresses:       strList([]string{"10.0.0.5"}),
		ExtraConfigLines:      strList([]string{"AcceptEnv LANG"}),
		Subsystems: sshServerSubsystemsListVal(t, []winclient.SSHServerSubsystem{
			{Name: "sftp", Command: "sftp-server.exe"},
			{Name: "aux", Command: "aux.exe"},
		}),
		MatchBlocks: sshServerMatchBlocksListVal(t, []winclient.SSHServerMatchBlock{
			{Criteria: "Group administrators", Directives: map[string]string{"log_level": "VERBOSE", "max_auth_tries": "3"}},
		}),
		HostKeys: sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{
			{Type: types.StringValue("rsa"), Bits: types.Int64Value(3072), Path: types.StringValue(`C:\ssh\rsa_key`), Fingerprint: types.StringUnknown(), PublicKey: types.StringUnknown()},
			{Type: types.StringValue("ed25519"), Bits: types.Int64Null(), Path: types.StringNull(), Fingerprint: types.StringUnknown(), PublicKey: types.StringUnknown()},
		}),
		HostKeyRegenerateOnChange: types.StringValue("v2"),
	}
	var diags diag.Diagnostics
	in := sshServerInputFromPlan(ctx, m, &diags)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.AddressFamily == nil || *in.AddressFamily != "inet" || in.Protocol == nil || *in.Protocol != "2" ||
		in.LogLevel == nil || *in.LogLevel != "INFO" || in.SyslogFacility == nil || *in.SyslogFacility != "LOCAL3" ||
		in.MaxStartups == nil || *in.MaxStartups != "5:30:60" {
		t.Errorf("string scalars not forwarded (INFO must stay non-nil = default-equivalent removal): %+v", in)
	}
	if in.MaxAuthTries == nil || *in.MaxAuthTries != 3 || in.MaxSessions == nil || *in.MaxSessions != 5 ||
		in.LoginGraceTime == nil || *in.LoginGraceTime != 0 || in.ClientAliveInterval == nil || *in.ClientAliveInterval != 15 ||
		in.ClientAliveCountMax == nil || *in.ClientAliveCountMax != 2 {
		t.Errorf("int scalars not forwarded (explicit 0 must stay non-nil): %+v", in)
	}
	if !reflect.DeepEqual(in.KexAlgorithms, []string{"curve25519-sha256"}) ||
		!reflect.DeepEqual(in.AuthenticationMethods, []string{"publickey", "publickey,password"}) ||
		!reflect.DeepEqual(in.ListenAddresses, []string{"10.0.0.5"}) ||
		!reflect.DeepEqual(in.ExtraConfigLines, []string{"AcceptEnv LANG"}) {
		t.Errorf("string lists not forwarded: %+v", in)
	}
	if len(in.Subsystems) != 2 || in.Subsystems[0].Name != "sftp" || in.Subsystems[1].Command != "aux.exe" {
		t.Errorf("subsystems not forwarded: %+v", in.Subsystems)
	}
	if len(in.MatchBlocks) != 1 || in.MatchBlocks[0].Criteria != "Group administrators" ||
		in.MatchBlocks[0].Directives["log_level"] != "VERBOSE" {
		t.Errorf("match_blocks not forwarded: %+v", in.MatchBlocks)
	}
	if len(in.HostKeys) != 2 || in.HostKeys[0].Type != "rsa" || in.HostKeys[0].Bits == nil || *in.HostKeys[0].Bits != 3072 ||
		in.HostKeys[0].Path != `C:\ssh\rsa_key` || in.HostKeys[1].Type != "ed25519" ||
		in.HostKeys[1].Bits != nil || in.HostKeys[1].Path != "" {
		t.Errorf("host_keys not forwarded (ed25519 bits/path must stay unset): %+v", in.HostKeys)
	}
	if in.HostKeyRegenerateOnChange != "v2" {
		t.Errorf("rotation token = %q, want v2 (carried for validation; flag derived separately)", in.HostKeyRegenerateOnChange)
	}

	// Known-empty -> non-nil empty (authoritative strip) for every
	// enhanced collection, distinct from the nil (untouched) cases above.
	empty := windowsSSHServerModel{
		KexAlgorithms:         strList([]string{}),
		AuthenticationMethods: strList([]string{}),
		ListenAddresses:       strList([]string{}),
		ExtraConfigLines:      strList([]string{}),
		Subsystems:            sshServerSubsystemsListVal(t, []winclient.SSHServerSubsystem{}),
		MatchBlocks:           sshServerMatchBlocksListVal(t, []winclient.SSHServerMatchBlock{}),
		HostKeys:              sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{}),
	}
	diags = diag.Diagnostics{}
	in = sshServerInputFromPlan(ctx, empty, &diags)
	if diags.HasError() {
		t.Fatalf("empty diags: %v", diags)
	}
	for name, isNil := range map[string]bool{
		"KexAlgorithms": in.KexAlgorithms == nil, "AuthenticationMethods": in.AuthenticationMethods == nil,
		"ListenAddresses": in.ListenAddresses == nil, "ExtraConfigLines": in.ExtraConfigLines == nil,
		"Subsystems": in.Subsystems == nil, "MatchBlocks": in.MatchBlocks == nil, "HostKeys": in.HostKeys == nil,
	} {
		if isNil {
			t.Errorf("known-empty %s must map to a non-nil empty slice (strip semantics)", name)
		}
	}
}

// TestSSHServerShouldRotateHostKeys_Table pins the rotation-flag
// derivation: Create rotates on any non-null token; Update rotates iff
// the planned token is non-null and differs from prior state (prior
// null/unknown counts as a change); token removal never rotates.
func TestSSHServerShouldRotateHostKeys_Table(t *testing.T) {
	nul := types.StringNull()
	unk := types.StringUnknown()
	v1 := types.StringValue("v1")
	v2 := types.StringValue("v2")
	for _, tc := range []struct {
		name        string
		plan, prior types.String
		create      bool
		want        bool
	}{
		{"create token", v1, nul, true, true},
		{"create no token null", nul, nul, true, false},
		{"create no token unknown", unk, nul, true, false},
		{"update same token", v1, v1, false, false},
		{"update changed token", v2, v1, false, true},
		{"update prior null", v1, nul, false, true},
		{"update prior unknown", v1, unk, false, true},
		{"update token removal null", nul, v1, false, false},
		{"update token removal unknown", unk, v1, false, false},
		{"update both null", nul, nul, false, false},
	} {
		if got := sshServerShouldRotateHostKeys(tc.plan, tc.prior, tc.create); got != tc.want {
			t.Errorf("%s: rotate=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestSSHServerModelFromStateHints_Enhanced pins the generalized hint
// projection: non-empty observed always wins; empty observed projects
// [] only under a known-empty hint (else null); host_keys is the one
// exception ([] hint overrides discovered keys); scalars come from the
// host; the rotation token comes from the hint only; the resource
// Match view is managed-only; authorized_keys_paths is always known.
func TestSSHServerModelFromStateHints_Enhanced(t *testing.T) {
	ctx := context.Background()
	st := sshServerEnhancedObservedState()
	strList := func(vals []string) types.List {
		v, d := types.ListValueFrom(ctx, types.StringType, vals)
		if d.HasError() {
			t.Fatalf("ListValueFrom: %v", d)
		}
		return v
	}

	t.Run("null hints: observed wins, empty projects null, token null", func(t *testing.T) {
		var diags diag.Diagnostics
		m := sshServerModelFromStateHints(ctx, st, windowsSSHServerModel{}, &diags)
		if diags.HasError() {
			t.Fatalf("diags: %v", diags)
		}
		if m.KexAlgorithms.IsNull() || len(m.KexAlgorithms.Elements()) != 1 {
			t.Errorf("kex non-empty observed must win, got %v", m.KexAlgorithms)
		}
		if !m.Ciphers.IsNull() {
			t.Errorf("ciphers empty observed + null hint must project null, got %v", m.Ciphers)
		}
		if !m.MACs.IsNull() {
			t.Errorf("macs nil observed + null hint must project null, got %v", m.MACs)
		}
		if !m.HostKeyRegenerateOnChange.IsNull() {
			t.Errorf("zero hint token must project null, got %v", m.HostKeyRegenerateOnChange)
		}
		if m.LogLevel.ValueString() != "VERBOSE" || m.AddressFamily.ValueString() != "inet" ||
			m.MaxAuthTries.ValueInt64() != 3 || m.LoginGraceTime.ValueInt64() != 30 ||
			m.MaxStartups.ValueString() != "5:30:60" {
			t.Errorf("scalars must come from observed state: %+v", m)
		}
		// Resource Match view = managed only (st.AllMatchBlocks has an extra unmanaged block).
		var blocks []windowsSSHServerMatchBlockModel
		diags.Append(m.MatchBlocks.ElementsAs(ctx, &blocks, false)...)
		if len(blocks) != 1 || blocks[0].Criteria.ValueString() != "Group administrators" {
			t.Errorf("resource match_blocks must surface MANAGED blocks only, got %+v", blocks)
		}
		var subs []windowsSSHServerSubsystemModel
		diags.Append(m.Subsystems.ElementsAs(ctx, &subs, false)...)
		if len(subs) != 1 || subs[0].Name.ValueString() != "sftp" {
			t.Errorf("subsystems must project observed, got %+v", subs)
		}
		if m.AuthorizedKeysPaths.IsNull() || len(m.AuthorizedKeysPaths.Elements()) != 1 {
			t.Errorf("authorized_keys_paths must always be a known map, got %v", m.AuthorizedKeysPaths)
		}
		if m.ExtraConfigLines.IsNull() || len(m.ExtraConfigLines.Elements()) != 1 {
			t.Errorf("extra_config_lines non-empty observed must win, got %v", m.ExtraConfigLines)
		}
	})

	t.Run("known-empty hints: empty observed -> [], non-empty observed still wins (except host_keys)", func(t *testing.T) {
		hint := windowsSSHServerModel{
			Ciphers:                   strList([]string{}),
			MACs:                      strList([]string{}),
			KexAlgorithms:             strList([]string{}),
			Subsystems:                sshServerSubsystemsListVal(t, []winclient.SSHServerSubsystem{}),
			ExtraConfigLines:          strList([]string{}),
			MatchBlocks:               sshServerMatchBlocksListVal(t, []winclient.SSHServerMatchBlock{}),
			HostKeyRegenerateOnChange: types.StringValue("v9"),
			LogLevel:                  types.StringValue("INFO"), // must lose to observed VERBOSE
		}
		var diags diag.Diagnostics
		m := sshServerModelFromStateHints(ctx, st, hint, &diags)
		if diags.HasError() {
			t.Fatalf("diags: %v", diags)
		}
		if m.Ciphers.IsNull() || len(m.Ciphers.Elements()) != 0 {
			t.Errorf("ciphers empty observed + empty hint must project [], got %v", m.Ciphers)
		}
		if m.MACs.IsNull() || len(m.MACs.Elements()) != 0 {
			t.Errorf("macs nil observed + empty hint must project [], got %v", m.MACs)
		}
		if m.KexAlgorithms.IsNull() || len(m.KexAlgorithms.Elements()) != 1 {
			t.Errorf("kex non-empty observed must win over empty hint, got %v", m.KexAlgorithms)
		}
		if m.Subsystems.IsNull() || len(m.Subsystems.Elements()) != 1 {
			t.Errorf("subsystems non-empty observed must win over empty hint, got %v", m.Subsystems)
		}
		if m.ExtraConfigLines.IsNull() || len(m.ExtraConfigLines.Elements()) != 1 {
			t.Errorf("extra_config_lines non-empty observed must win over empty hint, got %v", m.ExtraConfigLines)
		}
		if m.MatchBlocks.IsNull() || len(m.MatchBlocks.Elements()) != 1 {
			t.Errorf("match_blocks non-empty observed must win over empty hint, got %v", m.MatchBlocks)
		}
		if m.LogLevel.ValueString() != "VERBOSE" {
			t.Errorf("scalar hint must never override observed state, got %q", m.LogLevel.ValueString())
		}
		if m.HostKeyRegenerateOnChange.ValueString() != "v9" {
			t.Errorf("token must project from the hint (plan/prior), got %q", m.HostKeyRegenerateOnChange.ValueString())
		}
	})

	t.Run("host_keys empty hint overrides discovered keys; null/unknown token hints project null", func(t *testing.T) {
		hint := windowsSSHServerModel{
			HostKeys:                  sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{}),
			HostKeyRegenerateOnChange: types.StringUnknown(),
		}
		var diags diag.Diagnostics
		m := sshServerModelFromStateHints(ctx, st, hint, &diags)
		if diags.HasError() {
			t.Fatalf("diags: %v", diags)
		}
		if m.HostKeys.IsNull() || m.HostKeys.IsUnknown() || len(m.HostKeys.Elements()) != 0 {
			t.Errorf("host_keys [] hint must override discovered keys (authoritative strip), got %v", m.HostKeys)
		}
		if !m.HostKeyRegenerateOnChange.IsNull() {
			t.Errorf("unknown token hint must project null, got %v", m.HostKeyRegenerateOnChange)
		}
		// Null hint + empty observed -> null (not []).
		stEmpty := sshServerEnhancedObservedState()
		stEmpty.HostKeys = []winclient.SSHServerHostKey{}
		diags = diag.Diagnostics{}
		m2 := sshServerModelFromStateHints(ctx, stEmpty, windowsSSHServerModel{}, &diags)
		if !m2.HostKeys.IsNull() {
			t.Errorf("host_keys empty observed + null hint must project null, got %v", m2.HostKeys)
		}
	})

	t.Run("host key element projection: bits 0 -> null, empty path -> null, fingerprint/public_key carried", func(t *testing.T) {
		stk := sshServerEnhancedObservedState()
		stk.HostKeys = []winclient.SSHServerHostKey{
			{Type: "ed25519", Bits: 0, Path: "", Fingerprint: "SHA256:ed", PublicKey: "ssh-ed25519 AAAA"},
		}
		var diags diag.Diagnostics
		m := sshServerModelFromStateHints(ctx, stk, windowsSSHServerModel{}, &diags)
		if diags.HasError() {
			t.Fatalf("diags: %v", diags)
		}
		var keys []windowsSSHServerHostKeyModel
		diags.Append(m.HostKeys.ElementsAs(ctx, &keys, false)...)
		if diags.HasError() || len(keys) != 1 {
			t.Fatalf("host_keys decode: %v (%+v)", diags, keys)
		}
		if keys[0].Type.ValueString() != "ed25519" || !keys[0].Bits.IsNull() || !keys[0].Path.IsNull() ||
			keys[0].Fingerprint.ValueString() != "SHA256:ed" || keys[0].PublicKey.ValueString() != "ssh-ed25519 AAAA" {
			t.Errorf("host key element projection mismatch: %+v", keys[0])
		}
	})
}

// TestSSHServerEd25519Bits_RoundTrip pins the ed25519 bits fix: an
// observed ed25519 key reports 256 bits from ssh-keygen -l, but the
// RESOURCE projection must store bits as null, and the resulting
// model must map back to a winclient input with nil bits, so a
// planned-from-state update never trips the "bits must be unset for
// ed25519" pre-flight. rsa bits round-trip untouched. A legacy
// state-carried 256 (model built by hand, as pre-fix states hold)
// is likewise dropped on the way into the input, while an explicit
// config value is rejected by the config validator.
func TestSSHServerEd25519Bits_RoundTrip(t *testing.T) {
	ctx := context.Background()
	st := sshServerEnhancedObservedState() // rsa 3072 + ed25519 256, directive-backed
	var diags diag.Diagnostics
	m := sshServerModelFromStateHints(ctx, st, windowsSSHServerModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("projection diags: %v", diags)
	}
	var keys []windowsSSHServerHostKeyModel
	diags.Append(m.HostKeys.ElementsAs(ctx, &keys, false)...)
	if diags.HasError() || len(keys) != 2 {
		t.Fatalf("host_keys decode: %v (%+v)", diags, keys)
	}
	byType := map[string]windowsSSHServerHostKeyModel{}
	for _, k := range keys {
		byType[k.Type.ValueString()] = k
	}
	if got := byType["ed25519"]; !got.Bits.IsNull() {
		t.Errorf("resource projection must store ed25519 bits as null (observed 256), got %v", got.Bits)
	}
	if got := byType["rsa"]; got.Bits.IsNull() || got.Bits.ValueInt64() != 3072 {
		t.Errorf("rsa bits must round-trip as 3072, got %v", got.Bits)
	}

	// Model -> input: ed25519 bits nil, rsa bits forwarded.
	diags = diag.Diagnostics{}
	in := sshServerInputFromPlan(ctx, m, &diags)
	if diags.HasError() || len(in.HostKeys) != 2 {
		t.Fatalf("input diags/len: %v (%+v)", diags, in.HostKeys)
	}
	for _, hk := range in.HostKeys {
		switch hk.Type {
		case "ed25519":
			if hk.Bits != nil {
				t.Errorf("planned-from-state ed25519 input must carry nil bits, got %d", *hk.Bits)
			}
		case "rsa":
			if hk.Bits == nil || *hk.Bits != 3072 {
				t.Errorf("rsa input bits must forward 3072, got %+v", hk.Bits)
			}
		}
	}

	// Legacy state-carried 256 in a hand-built model is dropped too.
	legacy := windowsSSHServerModel{
		HostKeys: sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{
			{Type: types.StringValue("ed25519"), Bits: types.Int64Value(256), Path: types.StringValue(`C:\ProgramData\ssh\ssh_host_ed25519_key`), Fingerprint: types.StringValue("SHA256:ed"), PublicKey: types.StringValue("ssh-ed25519 AAAA")},
		}),
	}
	diags = diag.Diagnostics{}
	inLegacy := sshServerInputFromPlan(ctx, legacy, &diags)
	if diags.HasError() || len(inLegacy.HostKeys) != 1 || inLegacy.HostKeys[0].Bits != nil {
		t.Errorf("legacy state-carried ed25519 bits=256 must drop to nil in input, got %+v (diags %v)", inLegacy.HostKeys, diags)
	}

	// Explicit config bits on ed25519 are still rejected (config
	// validator); rsa bits in config pass.
	hkVal := func(elems []windowsSSHServerHostKeyModel) tftypes.Value {
		v := sshServerHostKeyModelListVal(t, elems)
		raw, err := v.ToTerraformValue(ctx)
		if err != nil {
			t.Fatalf("host_keys TF value: %v", err)
		}
		return raw
	}
	cfgFor := func(elems []windowsSSHServerHostKeyModel) tfsdk.Config {
		return tfsdk.Config{
			Raw:    sshServerObj(t, map[string]tftypes.Value{"host_keys": hkVal(elems)}),
			Schema: sshServerTestSchema(ctx),
		}
	}
	v := sshServerConfigValidator{}
	badResp := &resource.ValidateConfigResponse{}
	v.ValidateResource(ctx, resource.ValidateConfigRequest{Config: cfgFor([]windowsSSHServerHostKeyModel{
		{Type: types.StringValue("ed25519"), Bits: types.Int64Value(256), Path: types.StringNull(), Fingerprint: types.StringUnknown(), PublicKey: types.StringUnknown()},
	})}, badResp)
	if !badResp.Diagnostics.HasError() {
		t.Error("explicit ed25519 bits in config must be rejected by the config validator")
	}
	okResp := &resource.ValidateConfigResponse{}
	v.ValidateResource(ctx, resource.ValidateConfigRequest{Config: cfgFor([]windowsSSHServerHostKeyModel{
		{Type: types.StringValue("ed25519"), Bits: types.Int64Null(), Path: types.StringNull(), Fingerprint: types.StringUnknown(), PublicKey: types.StringUnknown()},
		{Type: types.StringValue("rsa"), Bits: types.Int64Value(3072), Path: types.StringNull(), Fingerprint: types.StringUnknown(), PublicKey: types.StringUnknown()},
	})}, okResp)
	if okResp.Diagnostics.HasError() {
		t.Errorf("unset ed25519 bits + rsa bits in config must pass, got %v", okResp.Diagnostics)
	}
}

// TestSSHServerConfigValidator_Registered pins the validator WIRING:
// the ed25519-bits guard only rejects explicit config in real plans
// if ConfigValidators() returns it, so drive the registered instance
// (not a hand-built one) against an explicit ed25519 bits config.
func TestSSHServerConfigValidator_Registered(t *testing.T) {
	ctx := context.Background()
	r := &windowsSSHServerResource{}
	validators := r.ConfigValidators(ctx)
	if len(validators) != 1 {
		t.Fatalf("ConfigValidators() = %d validators, want exactly 1 (the ed25519 bits guard)", len(validators))
	}
	v, ok := validators[0].(sshServerConfigValidator)
	if !ok {
		t.Fatalf("ConfigValidators()[0] = %T, want sshServerConfigValidator", validators[0])
	}
	if d := v.Description(ctx); !strings.Contains(d, "ed25519") {
		t.Errorf("validator Description must name ed25519, got %q", d)
	}
	if md := v.MarkdownDescription(ctx); md != v.Description(ctx) {
		t.Errorf("MarkdownDescription %q must equal Description %q", md, v.Description(ctx))
	}
	hkVal := sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{
		{Type: types.StringValue("ed25519"), Bits: types.Int64Value(256), Path: types.StringNull(), Fingerprint: types.StringUnknown(), PublicKey: types.StringUnknown()},
	})
	raw, err := hkVal.ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("host_keys TF value: %v", err)
	}
	cfg := tfsdk.Config{
		Raw:    sshServerObj(t, map[string]tftypes.Value{"host_keys": raw}),
		Schema: sshServerTestSchema(ctx),
	}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(ctx, resource.ValidateConfigRequest{Config: cfg}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("registered validator must reject explicit ed25519 bits in config")
	} else if joined := strings.Join(fpDiagSummaries(resp.Diagnostics), " "); !strings.Contains(joined, "bits must be unset for ed25519") {
		t.Errorf("registered validator diagnostic must name the ed25519 bits rule, got %q", joined)
	}
}

// TestSSHServerHostKeysNullHint_NoAdoption pins the host_keys=null
// adoption fix: when sshd_config has no HostKey lines (HostKeyPaths
// empty) the discovered default key files must NOT be projected
// into resource state — even when the hint is a non-empty prior
// state (the planned-from-state path) — so the next update sends
// host_keys as nil (untouched) and cannot trip the
// host_key_algorithms cross-check. A known-empty hint still
// projects [], and directive-backed keys (HostKeyPaths non-empty)
// still project.
func TestSSHServerHostKeysNullHint_NoAdoption(t *testing.T) {
	ctx := context.Background()
	st := sshServerEnhancedObservedState()
	st.HostKeyPaths = []string{} // no HostKey lines: discovered defaults only

	for _, tc := range []struct {
		name string
		hint windowsSSHServerModel
	}{
		{"null hint", windowsSSHServerModel{}},
		{"prior-state adopted hint (planned-from-state)", windowsSSHServerModel{
			HostKeys: sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{
				{Type: types.StringValue("rsa"), Bits: types.Int64Value(3072), Path: types.StringValue(`C:\ProgramData\ssh\ssh_host_rsa_key`), Fingerprint: types.StringValue("SHA256:rsa"), PublicKey: types.StringValue("ssh-rsa AAAA")},
				{Type: types.StringValue("ed25519"), Bits: types.Int64Null(), Path: types.StringValue(`C:\ProgramData\ssh\ssh_host_ed25519_key`), Fingerprint: types.StringValue("SHA256:ed"), PublicKey: types.StringValue("ssh-ed25519 AAAA")},
			}),
			HostKeyAlgorithms: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("ssh-ed25519")}),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diags diag.Diagnostics
			m := sshServerModelFromStateHints(ctx, st, tc.hint, &diags)
			if diags.HasError() {
				t.Fatalf("projection diags: %v", diags)
			}
			if !m.HostKeys.IsNull() {
				t.Fatalf("discovered default keys with no HostKey lines must project null, got %v", m.HostKeys)
			}
			// Planned-from-state forwarding: host_keys stays nil
			// (untouched) even with host_key_algorithms set, so the
			// winclient cross-check (which only runs for declared
			// keys) cannot trip on adopted keys.
			diags = diag.Diagnostics{}
			in := sshServerInputFromPlan(ctx, m, &diags)
			if diags.HasError() {
				t.Fatalf("input diags: %v", diags)
			}
			if in.HostKeys != nil {
				t.Errorf("null-adopted host_keys must forward as nil (untouched), got %+v", in.HostKeys)
			}
		})
	}

	// Known-empty hint still projects [] under no-HostKey-lines.
	var diags diag.Diagnostics
	mEmpty := sshServerModelFromStateHints(ctx, st, windowsSSHServerModel{
		HostKeys: sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{}),
	}, &diags)
	if diags.HasError() || mEmpty.HostKeys.IsNull() || len(mEmpty.HostKeys.Elements()) != 0 {
		t.Errorf("host_keys [] hint must project [] even with no HostKey lines, got %v (diags %v)", mEmpty.HostKeys, diags)
	}

	// Directive-backed keys still project (HostKeyPaths non-empty).
	stDir := sshServerEnhancedObservedState()
	diags = diag.Diagnostics{}
	mDir := sshServerModelFromStateHints(ctx, stDir, windowsSSHServerModel{}, &diags)
	if diags.HasError() || mDir.HostKeys.IsNull() || len(mDir.HostKeys.Elements()) != 2 {
		t.Errorf("directive-backed host keys must project, got %v (diags %v)", mDir.HostKeys, diags)
	}
}

// TestAddSSHServerDiag_NotFoundDelegationHint pins gap 1 diagnostics:
// the not_found detail must extend the delivered message with the
// windows_capability delegation hint on every op.
func TestAddSSHServerDiag_NotFoundDelegationHint(t *testing.T) {
	for _, op := range []string{"Create", "Update", "Read", "Delete", "ImportState"} {
		var diags diag.Diagnostics
		addSSHServerDiag(&diags, op, winclient.NewSSHServerError(winclient.SSHServerErrorNotFound, "gone", nil, nil))
		if !diags.HasError() {
			t.Fatalf("%s: expected error diagnostic", op)
		}
		joined := strings.Join(fpDiagSummaries(diags), " ")
		for _, frag := range []string{"OpenSSH.Server~~~~0.0.1.0", "windows_capability", "never provisions"} {
			if !strings.Contains(joined, frag) {
				t.Errorf("%s not_found diagnostic must contain delegation hint %q, got %q", op, frag, joined)
			}
		}
	}
}

// TestWindowsSSHServerResource_CreateUpdateEnhancedForwarding drives
// the enhanced plan -> winclient input wiring through Create/Update
// with the fake client, including rotation-flag derivation and the
// known-empty (strip) vs null (untouched) distinction end to end.
func TestWindowsSSHServerResource_CreateUpdateEnhancedForwarding(t *testing.T) {
	ctx := context.Background()
	live := sshServerEnhancedObservedState()
	subsTF, err := sshServerSubsystemsListVal(t, []winclient.SSHServerSubsystem{{Name: "sftp", Command: "sftp-server.exe"}}).ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("subsystems TF: %v", err)
	}
	hkTF, err := sshServerHostKeyModelListVal(t, []windowsSSHServerHostKeyModel{
		{Type: types.StringValue("rsa"), Bits: types.Int64Value(3072), Path: types.StringValue(`C:\ssh\rsa_key`), Fingerprint: types.StringUnknown(), PublicKey: types.StringUnknown()},
	}).ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("host_keys TF: %v", err)
	}

	// Create with token + enhanced values: rotation on, all forwarded.
	fc := &fakeSSHServerClient{createOut: live}
	r := &windowsSSHServerResource{ssh: fc}
	req := resource.CreateRequest{Plan: sshServerPlan(t, map[string]tftypes.Value{
		"kex_algorithms":                sshServerStringListValTF(t, []string{"curve25519-sha256"}),
		"log_level":                     tftypes.NewValue(tftypes.String, "VERBOSE"),
		"host_key_regenerate_on_change": tftypes.NewValue(tftypes.String, "v1"),
		"subsystems":                    subsTF,
		"host_keys":                     hkTF,
	})}
	resp := &resource.CreateResponse{State: sshServerState(t, nil)}
	r.Create(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if !fc.createIn.RotateHostKeys {
		t.Error("Create with a non-null token must set RotateHostKeys")
	}
	if fc.createIn.HostKeyRegenerateOnChange != "v1" {
		t.Errorf("token = %q, want v1", fc.createIn.HostKeyRegenerateOnChange)
	}
	if !reflect.DeepEqual(fc.createIn.KexAlgorithms, []string{"curve25519-sha256"}) ||
		fc.createIn.LogLevel == nil || *fc.createIn.LogLevel != "VERBOSE" ||
		len(fc.createIn.Subsystems) != 1 || len(fc.createIn.HostKeys) != 1 ||
		fc.createIn.HostKeys[0].Bits == nil || *fc.createIn.HostKeys[0].Bits != 3072 {
		t.Errorf("Create enhanced input not forwarded: %+v", fc.createIn)
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
	if m.HostKeyRegenerateOnChange.ValueString() != "v1" {
		t.Errorf("state token must project from plan, got %q", m.HostKeyRegenerateOnChange.ValueString())
	}

	// Create without token: no rotation.
	fc2 := &fakeSSHServerClient{createOut: live}
	r2 := &windowsSSHServerResource{ssh: fc2}
	resp2 := &resource.CreateResponse{State: sshServerState(t, nil)}
	r2.Create(ctx, resource.CreateRequest{Plan: sshServerPlan(t, nil)}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("Create(no token) diags: %v", fpDiagSummaries(resp2.Diagnostics))
	}
	if fc2.createIn.RotateHostKeys {
		t.Error("Create without a token must not rotate")
	}

	// Update: token change rotates, known-empty subsystems/extra strip
	// (non-nil empty), null match_blocks stays untouched (nil).
	fc3 := &fakeSSHServerClient{updateOut: live}
	r3 := &windowsSSHServerResource{ssh: fc3}
	emptySubsTF, err := sshServerSubsystemsListVal(t, []winclient.SSHServerSubsystem{}).ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("empty subsystems TF: %v", err)
	}
	req3 := resource.UpdateRequest{
		Plan: sshServerPlan(t, map[string]tftypes.Value{
			"host_key_regenerate_on_change": tftypes.NewValue(tftypes.String, "v2"),
			"subsystems":                    emptySubsTF,
			"extra_config_lines":            sshServerStringListValTF(t, []string{}),
		}),
		State: sshServerState(t, map[string]tftypes.Value{
			"host_key_regenerate_on_change": tftypes.NewValue(tftypes.String, "v1"),
		}),
	}
	resp3 := &resource.UpdateResponse{State: sshServerState(t, nil)}
	r3.Update(ctx, req3, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp3.Diagnostics))
	}
	if !fc3.updateIn.RotateHostKeys {
		t.Error("Update with changed token (v1 -> v2) must rotate")
	}
	if fc3.updateIn.Subsystems == nil || len(fc3.updateIn.Subsystems) != 0 {
		t.Errorf("known-empty subsystems plan must forward as non-nil empty (strip), got %+v", fc3.updateIn.Subsystems)
	}
	if fc3.updateIn.ExtraConfigLines == nil || len(fc3.updateIn.ExtraConfigLines) != 0 {
		t.Errorf("known-empty extra_config_lines plan must forward as non-nil empty (strip), got %+v", fc3.updateIn.ExtraConfigLines)
	}
	if fc3.updateIn.MatchBlocks != nil {
		t.Errorf("null match_blocks plan must stay nil (untouched), got %+v", fc3.updateIn.MatchBlocks)
	}
	if fc3.updateIn.HostKeys != nil {
		t.Errorf("null host_keys plan must stay nil (legacy behavior), got %+v", fc3.updateIn.HostKeys)
	}

	// Update with unchanged token: no rotation.
	fc4 := &fakeSSHServerClient{updateOut: live}
	r4 := &windowsSSHServerResource{ssh: fc4}
	req4 := resource.UpdateRequest{
		Plan: sshServerPlan(t, map[string]tftypes.Value{
			"host_key_regenerate_on_change": tftypes.NewValue(tftypes.String, "v2"),
		}),
		State: sshServerState(t, map[string]tftypes.Value{
			"host_key_regenerate_on_change": tftypes.NewValue(tftypes.String, "v2"),
		}),
	}
	resp4 := &resource.UpdateResponse{State: sshServerState(t, nil)}
	r4.Update(ctx, req4, resp4)
	if resp4.Diagnostics.HasError() {
		t.Fatalf("Update(same token) diags: %v", fpDiagSummaries(resp4.Diagnostics))
	}
	if fc4.updateIn.RotateHostKeys {
		t.Error("Update with unchanged token must not rotate")
	}
}

// TestWindowsSSHServerResource_ReadEnhancedHintsPreserved pins Read
// hint semantics: the token is carried from prior state (never the
// host), a prior known-empty collection stays [] under empty observed,
// and non-empty observed collections win over a null prior hint.
func TestWindowsSSHServerResource_ReadEnhancedHintsPreserved(t *testing.T) {
	ctx := context.Background()
	live := sshServerEnhancedObservedState()
	live.KexAlgorithms = []string{} // empty observed; prior [] hint must keep []
	fc := &fakeSSHServerClient{readOut: live}
	r := &windowsSSHServerResource{ssh: fc}
	prior := sshServerState(t, map[string]tftypes.Value{
		"host_key_regenerate_on_change": tftypes.NewValue(tftypes.String, "v1"),
		"kex_algorithms":                sshServerStringListValTF(t, []string{}),
	})
	resp := &resource.ReadResponse{State: sshServerState(t, nil)}
	r.Read(ctx, resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
	if m.HostKeyRegenerateOnChange.ValueString() != "v1" {
		t.Errorf("token must be carried from prior state on Read, got %q", m.HostKeyRegenerateOnChange.ValueString())
	}
	if m.KexAlgorithms.IsNull() || len(m.KexAlgorithms.Elements()) != 0 {
		t.Errorf("prior [] kex hint + empty observed must stay [], got %v", m.KexAlgorithms)
	}
	if !m.Ciphers.IsNull() {
		t.Error("ciphers empty observed + null prior must project null")
	}
	if len(m.Subsystems.Elements()) != 1 {
		t.Errorf("subsystems non-empty observed must win on Read, got %v", m.Subsystems)
	}
}

// TestWindowsSSHServerResource_DeleteEnhancedStateClearsOnlyKeys pins
// provider Delete semantics for enhanced state: the pre-clear Update
// carries ONLY the cleared authorized_keys (no enhanced fields, no
// rotation), the winclient Delete (script-pinned defaults-as-removal
// restore) does the rest, and with no managed keys no Update is sent
// at all even when enhanced collections are present in state.
func TestWindowsSSHServerResource_DeleteEnhancedStateClearsOnlyKeys(t *testing.T) {
	ctx := context.Background()
	subsTF, err := sshServerSubsystemsListVal(t, []winclient.SSHServerSubsystem{{Name: "sftp", Command: "sftp-server.exe"}}).ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("subsystems TF: %v", err)
	}
	enhancedState := func(withKeys bool) tfsdk.State {
		over := map[string]tftypes.Value{
			"id":                            tftypes.NewValue(tftypes.String, winclient.SSHServerSingletonID),
			"subsystems":                    subsTF,
			"host_key_regenerate_on_change": tftypes.NewValue(tftypes.String, "v1"),
			"kex_algorithms":                sshServerStringListValTF(t, []string{"curve25519-sha256"}),
		}
		if withKeys {
			over["authorized_keys"] = sshServerKeysValue(t, map[string]string{"alice": "ssh-ed25519 AAAA alice"})
		}
		return sshServerState(t, over)
	}

	cleared := okSSHServerState()
	cleared.AuthorizedKeys = map[string]string{}
	fc := &fakeSSHServerClient{updateOut: cleared}
	r := &windowsSSHServerResource{ssh: fc}
	resp := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r.Delete(ctx, resource.DeleteRequest{State: enhancedState(true)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.updateCalls != 1 || fc.deleteCalls != 1 {
		t.Fatalf("want 1 clear-Update + 1 Delete, got %d/%d", fc.updateCalls, fc.deleteCalls)
	}
	if len(fc.updateIn.AuthorizedKeys) != 1 || fc.updateIn.AuthorizedKeys["alice"] != "" {
		t.Errorf("clear map = %+v, want alice->empty only", fc.updateIn.AuthorizedKeys)
	}
	if fc.updateIn.KexAlgorithms != nil || fc.updateIn.Subsystems != nil || fc.updateIn.MatchBlocks != nil ||
		fc.updateIn.HostKeys != nil || fc.updateIn.ExtraConfigLines != nil || fc.updateIn.LogLevel != nil ||
		fc.updateIn.RotateHostKeys || fc.updateIn.HostKeyRegenerateOnChange != "" {
		t.Errorf("Delete pre-clear must carry ONLY cleared keys (winclient Delete restores defaults), got %+v", fc.updateIn)
	}

	fc2 := &fakeSSHServerClient{}
	r2 := &windowsSSHServerResource{ssh: fc2}
	resp2 := &resource.DeleteResponse{State: sshServerState(t, nil)}
	r2.Delete(ctx, resource.DeleteRequest{State: enhancedState(false)}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("Delete(no keys) diags: %v", fpDiagSummaries(resp2.Diagnostics))
	}
	if fc2.updateCalls != 0 || fc2.deleteCalls != 1 {
		t.Errorf("no managed keys: want 0 Updates + 1 Delete despite enhanced state, got %d/%d", fc2.updateCalls, fc2.deleteCalls)
	}
}

// TestWindowsSSHServerResource_ImportEnhancedState pins import "sshd"
// adoption of the enhanced effective surface: token imports null,
// discovered host keys/subsystems/extra/managed-Match/scalars/
// authorized_keys_paths are adopted, unmanaged Match blocks are not.
func TestWindowsSSHServerResource_ImportEnhancedState(t *testing.T) {
	ctx := context.Background()
	live := sshServerEnhancedObservedState()
	fc := &fakeSSHServerClient{readOut: live}
	r := &windowsSSHServerResource{ssh: fc}
	resp := &resource.ImportStateResponse{State: sshServerState(t, nil)}
	r.ImportState(ctx, resource.ImportStateRequest{ID: winclient.SSHServerSingletonID}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Import diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var m windowsSSHServerModel
	resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
	if !m.HostKeyRegenerateOnChange.IsNull() {
		t.Errorf("token must import as null (first configured token rotates once), got %v", m.HostKeyRegenerateOnChange)
	}
	if m.LogLevel.ValueString() != "VERBOSE" || m.MaxAuthTries.ValueInt64() != 3 ||
		m.KexAlgorithms.IsNull() || len(m.KexAlgorithms.Elements()) != 1 {
		t.Errorf("imported scalars/lists mismatch: log=%q tries=%d kex=%v", m.LogLevel.ValueString(), m.MaxAuthTries.ValueInt64(), m.KexAlgorithms)
	}
	var blocks []windowsSSHServerMatchBlockModel
	resp.Diagnostics.Append(m.MatchBlocks.ElementsAs(ctx, &blocks, false)...)
	if len(blocks) != 1 || blocks[0].Criteria.ValueString() != "Group administrators" {
		t.Errorf("import must adopt MANAGED match blocks only (unmanaged 'User bob' excluded), got %+v", blocks)
	}
	var subs []windowsSSHServerSubsystemModel
	resp.Diagnostics.Append(m.Subsystems.ElementsAs(ctx, &subs, false)...)
	if len(subs) != 1 || subs[0].Name.ValueString() != "sftp" {
		t.Errorf("imported subsystems mismatch: %+v", subs)
	}
	var keys []windowsSSHServerHostKeyModel
	resp.Diagnostics.Append(m.HostKeys.ElementsAs(ctx, &keys, false)...)
	if len(keys) != 2 || keys[0].Type.ValueString() != "rsa" || keys[0].Bits.ValueInt64() != 3072 ||
		keys[0].Fingerprint.ValueString() != "SHA256:rsa" || keys[1].Type.ValueString() != "ed25519" {
		t.Errorf("imported host_keys mismatch: %+v", keys)
	}
	if m.AuthorizedKeysPaths.IsNull() || len(m.AuthorizedKeysPaths.Elements()) != 1 {
		t.Errorf("imported authorized_keys_paths must be populated, got %v", m.AuthorizedKeysPaths)
	}
	if m.ExtraConfigLines.IsNull() || len(m.ExtraConfigLines.Elements()) != 1 {
		t.Errorf("imported extra_config_lines mismatch: %v", m.ExtraConfigLines)
	}

	// Absent sshd on import: delegation hint, not RemoveResource.
	fc2 := &fakeSSHServerClient{readOut: nil}
	r2 := &windowsSSHServerResource{ssh: fc2}
	resp2 := &resource.ImportStateResponse{State: sshServerState(t, nil)}
	r2.ImportState(ctx, resource.ImportStateRequest{ID: winclient.SSHServerSingletonID}, resp2)
	if !resp2.Diagnostics.HasError() {
		t.Fatal("import of absent sshd must error")
	}
	if joined := strings.Join(fpDiagSummaries(resp2.Diagnostics), " "); !strings.Contains(joined, "OpenSSH.Server~~~~0.0.1.0") {
		t.Errorf("absent-import diagnostic must carry the delegation hint, got %q", joined)
	}
}
