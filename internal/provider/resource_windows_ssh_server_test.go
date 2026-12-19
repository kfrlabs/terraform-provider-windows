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
